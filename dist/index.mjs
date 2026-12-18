// src/index.ts
import { randomUUID as randomUUID2 } from "node:crypto";
import { appendFileSync } from "node:fs";
import { readFile } from "node:fs/promises";

// src/lib.ts
import { gzipSync } from "node:zlib";

// ../mcp-server/src/vendor/report-kit/score-format.ts
var INTL_LOCALES = { tr: "tr-TR", en: "en-US", nl: "nl-NL" };
function formatScoreNumber(score2, lang) {
  const base = lang.split(/[-_]/)[0]?.toLowerCase() ?? "en";
  const locale = INTL_LOCALES[base] ?? lang.replace("_", "-");
  const digits = Number.isInteger(Math.round(score2 * 10) / 10) ? 0 : 1;
  try {
    return new Intl.NumberFormat(locale, { minimumFractionDigits: digits, maximumFractionDigits: digits }).format(score2);
  } catch {
    return score2.toFixed(digits);
  }
}

// ../mcp-server/src/vendor/report-kit/sarif-uri.ts
var isObj = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
function webArtifactLocation(raw) {
  const m = /^(https?):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?/i.exec(raw.trim());
  if (!m) return null;
  const scheme = (m[1] ?? "").toLowerCase();
  let host = (m[2] ?? "").replace(/^.*@/, "").toLowerCase();
  if (scheme === "https" && host.endsWith(":443") || scheme === "http" && host.endsWith(":80")) host = host.replace(/:\d+$/, "");
  if (!host) return null;
  const baseUri = `${scheme}://${host}/`;
  const uriBaseId = `WEBROOT_${scheme}_${host.replace(/[^a-z0-9.-]/g, "_")}`;
  let rel = (m[3] ?? "").replace(/^\//, "") + (m[4] ?? "");
  if (rel === "" || rel.startsWith("?") || rel.startsWith("/") || /^[^/?]*:/.test(rel)) rel = `./${rel}`;
  return { uri: rel, uriBaseId, baseUri };
}
function relativizeWebUris(log) {
  if (!isObj(log) || !Array.isArray(log.runs)) return log;
  const runs = log.runs.map((run0) => {
    if (!isObj(run0)) return run0;
    const bases = {};
    const art = (al) => {
      if (!isObj(al) || typeof al.uri !== "string" || al.uriBaseId !== void 0) return al;
      const w = webArtifactLocation(al.uri);
      if (!w) return al;
      bases[w.uriBaseId] = w.baseUri;
      return { ...al, uri: w.uri, uriBaseId: w.uriBaseId };
    };
    const loc = (l) => {
      if (!isObj(l) || !isObj(l.physicalLocation)) return l;
      const pl = l.physicalLocation;
      const al = art(pl.artifactLocation);
      if (al === pl.artifactLocation) return l;
      const region = isObj(pl.region) ? pl.region : {};
      return { ...l, physicalLocation: { ...pl, artifactLocation: al, region: typeof region.startLine === "number" ? region : { ...region, startLine: 1 } } };
    };
    const locs = (v) => Array.isArray(v) ? v.map(loc) : v;
    const run = { ...run0 };
    if (Array.isArray(run0.results)) {
      run.results = run0.results.map((r) => {
        if (!isObj(r)) return r;
        const out = { ...r };
        if ("locations" in r) out.locations = locs(r.locations);
        if ("relatedLocations" in r) out.relatedLocations = locs(r.relatedLocations);
        if ("analysisTarget" in r) out.analysisTarget = art(r.analysisTarget);
        return out;
      });
    }
    if (Array.isArray(run0.invocations)) {
      run.invocations = run0.invocations.map((inv) => {
        if (!isObj(inv) || !Array.isArray(inv.toolExecutionNotifications)) return inv;
        return { ...inv, toolExecutionNotifications: inv.toolExecutionNotifications.map((n) => isObj(n) && "locations" in n ? { ...n, locations: locs(n.locations) } : n) };
      });
    }
    if (Array.isArray(run0.artifacts)) {
      run.artifacts = run0.artifacts.map((a) => isObj(a) && "location" in a ? { ...a, location: art(a.location) } : a);
    }
    if (Object.keys(bases).length) {
      const prev = isObj(run0.originalUriBaseIds) ? run0.originalUriBaseIds : {};
      const merged = { ...prev };
      for (const id of Object.keys(bases).sort()) if (!(id in merged)) merged[id] = { uri: bases[id] };
      run.originalUriBaseIds = merged;
    }
    return run;
  });
  return { ...log, runs };
}

// src/lib.ts
var TOOL_AUDIT_CONTRACT = "afy-tool-audit/1";
function rec(v) {
  return v && typeof v === "object" && !Array.isArray(v) ? v : null;
}
function readToolReport(v) {
  const r = rec(v);
  if (!r || r.contract !== TOOL_AUDIT_CONTRACT) return null;
  const counts = rec(r.counts);
  const lock = rec(r.lock);
  if (!counts || !lock || !Array.isArray(r.findings)) return null;
  const str4 = (x) => typeof x === "string" ? x : "";
  const open = r.findings.map(rec).filter((f) => f !== null && f.locked !== true).map((f) => ({ severity: str4(f.severity), criterion: str4(f.criterion), rule: str4(f.rule), selector: str4(f.selector), message: str4(f.message) }));
  return {
    score: normalizeScore(r.score),
    // Chrome uzantısının "Violations" sayısı (wcagIssueCount; öneriler hariç, V16/C14 11.12); eski panelde toplam.
    issueCount: typeof counts.wcagIssueCount === "number" ? safeCount(counts.wcagIssueCount) : safeCount(counts.issueCount),
    openCount: safeCount(lock.openCount),
    lockedCount: safeCount(lock.lockedCount),
    open
  };
}
var LIVE_SEVERITIES = ["critical", "serious", "moderate", "minor"];
function liveScanCompletedData(scans, score2) {
  let total = 0;
  let suggestions = 0;
  const bySeverity2 = { critical: 0, serious: 0, moderate: 0, minor: 0 };
  for (const s of scans) {
    const view = readToolReport(s.report);
    const counts = rec(rec(s.report)?.counts);
    if (view && counts) {
      total += view.issueCount;
      suggestions += safeCount(counts.bestPracticeIssueCount);
      const sev = rec(counts.wcagBySeverity) ?? {};
      for (const k of LIVE_SEVERITIES) bySeverity2[k] = (bySeverity2[k] ?? 0) + safeCount(sev[k]);
    } else {
      total += safeCount(s.violations_count);
      bySeverity2.critical = (bySeverity2.critical ?? 0) + safeCount(s.critical_count);
    }
  }
  return { score: score2, total_violations: total, suggestions, by_severity: bySeverity2 };
}
var LIB_TEXT = {
  en: {
    zero: "Note: automated checks catch only machine-measurable criteria; 0 findings does not mean the page conforms to WCAG (keyboard, screen reader and content review need a person).",
    locked: (n, url) => `${n} ${n === 1 ? "finding" : "findings"} locked \u2014 upgrade your plan to see details: ${url}`,
    emptyPage: (n) => `The page looked empty${n}: it could not be measured, so there is no score (an empty page never passes). Check that the page loads without a login and without script errors.`,
    elements: (n) => ` (${n} ${n === 1 ? "element" : "elements"})`,
    gateServerExit: (ec) => `the server returned exit_code=${ec}`,
    gateNoScore: "no score (the audit produced no score, so the threshold cannot be checked)",
    gateBelow: (sc, th) => `score ${sc} is below the threshold ${th}`,
    gateCritical: (n) => `${n} critical ${n === 1 ? "violation" : "violations"}`,
    gateRejected: (why) => `The server said passed, but the local gate rejected it: ${why}`,
    capNote: "\n\n> The summary was shortened because of the GitHub limit (1 MiB); the full results are in the accessfy.ai dashboard.",
    title: (ok, level) => `## ${ok ? "\u2705" : "\u274C"} Accessfy accessibility gate \u2014 WCAG 2.2 ${level}`,
    threshold: (th) => `Passing score: **${th}/100**`,
    watchLive: "Watch live in the dashboard",
    tableHead: "| URL | Score | Result | Definite violations (gate) | Critical | Total findings (heuristics included) |",
    scanError: "\u26A0\uFE0F Scan error",
    passed: "\u2705 Passed",
    failed: "\u274C Failed",
    topCriteria: "### Most frequently failed WCAG criteria",
    onPages: (n) => `${n} ${n === 1 ? "page" : "pages"}`,
    details: "### Finding details (same count as the Chrome extension)",
    pageLine: (url, sc, total, open) => `**${url}** \u2014 score ${sc}, violations ${total}, with details ${open}`,
    moreOpen: (n) => `- \u2026 ${n} more open ${n === 1 ? "finding" : "findings"} (SARIF / dashboard report)`,
    localGate: "### Local gate check",
    scanErrors: "### Scan errors",
    footer: '_The gate decides only on definite (automated, deterministic) violations. "Total findings" also includes heuristic rules and matches the accessfy.ai dashboard report. Each scan is one page; on live sites dynamic content (sliders, lazy loading) can move the score by a few points between scans. 0 findings does not mean the page conforms._',
    annScanError: "Accessfy: scan error",
    annCritical: "Accessfy: critical violation",
    annBelow: "Accessfy: below the threshold",
    annPassed: "Accessfy: passed",
    annMore: (n) => ` (+${n} more ${n === 1 ? "URL" : "URLs"} at this level; see the job summary, GitHub shows at most 10 annotations per level)`,
    badUrl: (label) => `${label} is not a valid address. Use a full address such as https://app.accessfy.ai.`,
    onlyHttps: (label) => `${label}: only https:// is supported.`,
    noCreds: (label) => `${label}: the address must not contain a user name or password.`,
    httpsRemote: (label) => `${label}: use https:// for addresses that are not local (the API key is never sent as plain text). Local addresses: localhost, 127.0.0.1, [::1].`,
    keyExpired: "Your API key has expired (keys are valid for one year). Create a new key in the dashboard under Settings \u2192 API keys and update the `ACCESSFY_API_KEY` secret.",
    keyInvalid: "The API key is not valid: it may be mistyped, revoked or expired (keys are valid for one year). Create a new key in the dashboard under Settings \u2192 API keys and update the `ACCESSFY_API_KEY` secret.",
    aaaPlan: "WCAG level AAA is not included in your plan (it needs the Pro plan or above). Use `level: AA`, or upgrade at https://accessfy.ai/pricing.",
    ciPlan: "Your plan does not include CI checks (they need the Pro plan or above). Upgrade at https://accessfy.ai/pricing.",
    notVerified: (host) => `This site${host ? ` (${host})` : ""} is not verified in your accessfy.ai account. Add the site in the dashboard and verify that you own it.`,
    readOnly: "Your account is read-only because a payment is due, so new scans are paused. Complete the payment in the dashboard under Billing.",
    forbidden: "You are not allowed to do this. The owner of this API key may not have access to this resource; check the key's account.",
    edgeBlocked: "Access was refused before the request reached accessfy.ai (no accessfy.ai error code in the response): a firewall or CDN may be blocking the runner. Check the runner's IP address and your firewall rules.",
    scope: "This API key does not have the `audit:ci` scope. Create a key with the `audit:ci` scope in the dashboard under Settings \u2192 API keys.",
    quota: "Your monthly scan allowance is used up. Upgrade at https://accessfy.ai/pricing or wait until it renews.",
    runPages: (limit) => `${limit !== null ? `Your plan scans at most ${limit} ${limit === 1 ? "page" : "pages"} per CI run` : "Your plan's page limit per CI run is reached"}. The remaining pages were not scanned and were not taken from your monthly allowance. Lower \`max-pages\`, or upgrade at https://accessfy.ai/pricing.`,
    rate: (ra) => `Too many requests right now.${ra ? ` Wait ${ra} ${ra === "1" ? "second" : "seconds"} and try again.` : " Wait a minute and try again."}`,
    engineOff: "The Accessfy audit engine is switched off on this server. Try again later; if it keeps happening, contact info@accessfy.ai.",
    unavailable: (ra) => `accessfy.ai is temporarily unavailable.${ra ? ` Wait ${ra} ${ra === "1" ? "second" : "seconds"} and try again.` : " Try again in a few minutes."}`,
    generic: "accessfy.ai could not complete the request. Check the inputs and try again; if it keeps happening, contact info@accessfy.ai.",
    inputRejected: (code) => `accessfy.ai rejected the request (${code}). Check the action inputs and try again.`
  },
  tr: {
    zero: "Not: otomatik denetim yaln\u0131z makinece \xF6l\xE7\xFClebilen \xF6l\xE7\xFCtleri yakalar; 0 bulgu WCAG uyumu demek de\u011Fildir (klavye, ekran okuyucu ve i\xE7erik incelemesi insan ister).",
    locked: (n, url) => `${n} bulgu kilitli \u2014 ayr\u0131nt\u0131 i\xE7in plan\u0131n\u0131z\u0131 y\xFCkseltin: ${url}`,
    emptyPage: (n) => `Sayfa bo\u015F g\xF6r\xFCnd\xFC${n}: \xF6l\xE7\xFClemedi, puan yok (bo\u015F sayfa ge\xE7mi\u015F say\u0131lmaz). Sayfan\u0131n giri\u015Fsiz ve JS hatas\u0131z y\xFCklendi\u011Fini kontrol edin.`,
    elements: (n) => ` (${n} \xF6\u011Fe)`,
    gateServerExit: (ec) => `sunucu exit_code=${ec}`,
    gateNoScore: "skor yok (denetim skor \xFCretmedi; e\u015Fik do\u011Frulanamaz)",
    gateBelow: (sc, th) => `skor ${sc} < e\u015Fik ${th}`,
    gateCritical: (n) => `${n} kritik ihlal`,
    gateRejected: (why) => `Sunucu ge\xE7ti dedi ama yerel kap\u0131 reddetti: ${why}`,
    capNote: "\n\n> \xD6zet GitHub s\u0131n\u0131r\u0131 (1 MiB) nedeniyle k\u0131salt\u0131ld\u0131; tam sonu\xE7lar accessfy.ai dashboard'unda.",
    title: (ok, level) => `## ${ok ? "\u2705" : "\u274C"} Accessfy eri\u015Filebilirlik kap\u0131s\u0131 \u2014 WCAG 2.2 ${level}`,
    threshold: (th) => `Ge\xE7me e\u015Fi\u011Fi: **${th}/100**`,
    watchLive: "Dashboard'da canl\u0131 izle",
    tableHead: "| URL | Skor | Sonu\xE7 | Kesin ihlal (kap\u0131) | Kritik | Toplam bulgu (sezgisel dahil) |",
    scanError: "\u26A0\uFE0F Tarama hatas\u0131",
    passed: "\u2705 Ge\xE7ti",
    failed: "\u274C Kald\u0131",
    topCriteria: "### En s\u0131k ba\u015Far\u0131s\u0131z WCAG \xF6l\xE7\xFCtleri",
    onPages: (n) => `${n} sayfada`,
    details: "### Bulgu ayr\u0131nt\u0131lar\u0131 (Chrome uzant\u0131s\u0131yla ayn\u0131 say\u0131m)",
    pageLine: (url, sc, total, open) => `**${url}** \u2014 puan ${sc}, ihlal ${total}, ayr\u0131nt\u0131s\u0131 a\xE7\u0131k ${open}`,
    moreOpen: (n) => `- \u2026 ${n} a\xE7\u0131k bulgu daha (SARIF / panel raporu)`,
    localGate: "### Yerel kap\u0131 savunmas\u0131",
    scanErrors: "### Tarama hatalar\u0131",
    footer: '_Kap\u0131 karar\u0131 yaln\u0131zca kesin (otomatik, deterministik) ihlallerle verilir. "Toplam bulgu" sezgisel kurallar\u0131 da i\xE7erir ve accessfy.ai dashboard raporundaki say\u0131yla ayn\u0131d\u0131r. Her tarama tek sayfad\u0131r; canl\u0131 sitelerde dinamik i\xE7erik (slider, lazy-load) skoru taramadan taramaya birka\xE7 puan oynatabilir. 0 bulgu WCAG uyumu demek de\u011Fildir._',
    annScanError: "Accessfy: tarama hatas\u0131",
    annCritical: "Accessfy: kritik ihlal",
    annBelow: "Accessfy: e\u015Fik alt\u0131nda",
    annPassed: "Accessfy: ge\xE7ti",
    annMore: (n) => ` (+${n} URL daha bu seviyede; ek a\xE7\u0131klama s\u0131n\u0131r\u0131 nedeniyle i\u015F \xF6zetine bak\u0131n)`,
    badUrl: (label) => `${label} ge\xE7erli bir adres de\u011Fil. https://app.accessfy.ai gibi tam bir adres verin.`,
    onlyHttps: (label) => `${label}: yaln\u0131zca https:// desteklenir.`,
    noCreds: (label) => `${label}: adreste kullan\u0131c\u0131 ad\u0131/parola olamaz.`,
    httpsRemote: (label) => `${label}: yerel olmayan adreslerde https:// zorunludur (API anahtar\u0131 a\xE7\u0131k metin g\xF6nderilmez). Yerel adres: localhost, 127.0.0.1, [::1].`,
    keyExpired: "API anahtar\u0131n\u0131z\u0131n s\xFCresi dolmu\u015F (anahtarlar 1 y\u0131l ge\xE7erli). Panel \u2192 Ayarlar \u2192 API anahtarlar\u0131 b\xF6l\xFCm\xFCnden yeni anahtar olu\u015Fturup `ACCESSFY_API_KEY` s\u0131rr\u0131n\u0131 g\xFCncelleyin.",
    keyInvalid: "API anahtar\u0131 ge\xE7ersiz, iptal edilmi\u015F ya da s\xFCresi dolmu\u015F (anahtarlar 1 y\u0131l ge\xE7erli). Panel \u2192 Ayarlar \u2192 API anahtarlar\u0131 b\xF6l\xFCm\xFCnden yeni anahtar olu\u015Fturup `ACCESSFY_API_KEY` s\u0131rr\u0131n\u0131 g\xFCncelleyin.",
    aaaPlan: "WCAG AAA seviyesi plan\u0131n\u0131zda yok (Pro ve \xFCzeri gerekir). `level: AA` kullan\u0131n ya da https://accessfy.ai/pricing adresinden y\xFCkseltin.",
    ciPlan: "Plan\u0131n\u0131z CI kap\u0131s\u0131n\u0131 i\xE7ermiyor (Pro ve \xFCzeri gerekir). https://accessfy.ai/pricing adresinden y\xFCkseltin.",
    notVerified: (host) => `Bu site${host ? ` (${host})` : ""} hesab\u0131n\u0131zda do\u011Frulanmam\u0131\u015F. Panelde siteyi ekleyip sahipli\u011Fini do\u011Frulay\u0131n.`,
    readOnly: "Hesap ask\u0131da ve salt okunur kipte; yeni taramalar durdu. Panel \u2192 Faturalama b\xF6l\xFCm\xFCnden \xF6demeyi tamamlay\u0131n.",
    forbidden: "Bu i\u015Flem i\xE7in yetkiniz yok. Anahtar\u0131n sahibi bu kayna\u011Fa eri\u015Femiyor olabilir; anahtar\u0131n hesab\u0131n\u0131 denetleyin.",
    edgeBlocked: "Eri\u015Fim, istek accessfy.ai'ye ula\u015Fmadan reddedildi (yan\u0131tta accessfy.ai hata kodu yok): bir g\xFCvenlik duvar\u0131 ya da CDN \xE7al\u0131\u015Ft\u0131r\u0131c\u0131y\u0131 engelliyor olabilir. \xC7al\u0131\u015Ft\u0131r\u0131c\u0131 IP'sini ve g\xFCvenlik duvar\u0131 kurallar\u0131n\u0131 denetleyin.",
    scope: "Bu API anahtar\u0131n\u0131n `audit:ci` kapsam\u0131 yok. Panel \u2192 Ayarlar \u2192 API anahtarlar\u0131 b\xF6l\xFCm\xFCnden `audit:ci` kapsaml\u0131 bir anahtar olu\u015Fturun.",
    quota: "Ayl\u0131k tarama kotan\u0131z doldu. https://accessfy.ai/pricing adresinden y\xFCkseltin ya da kotan\u0131n yenilenmesini bekleyin.",
    runPages: (limit) => `${limit !== null ? `Plan\u0131n\u0131z CI ko\u015Fusu ba\u015F\u0131na en \xE7ok ${limit} sayfa tarar` : "Plan\u0131n\u0131z\u0131n ko\u015Fu ba\u015F\u0131na sayfa s\u0131n\u0131r\u0131 doldu"}. Kalan sayfalar taranmad\u0131 ve ayl\u0131k hakk\u0131n\u0131zdan d\xFC\u015F\xFClmedi. \`max-pages\` de\u011Ferini d\xFC\u015F\xFCr\xFCn ya da https://accessfy.ai/pricing adresinden y\xFCkseltin.`,
    rate: (ra) => `\u015Eu an \xE7ok fazla istek var.${ra ? ` ${ra} saniye bekleyip yeniden deneyin.` : " Bir dakika bekleyip yeniden deneyin."}`,
    engineOff: "Accessfy denetim motoru bu sunucuda kapal\u0131. Daha sonra yeniden deneyin; s\xFCrerse info@accessfy.ai adresine yaz\u0131n.",
    unavailable: (ra) => `accessfy.ai ge\xE7ici olarak kullan\u0131lam\u0131yor.${ra ? ` ${ra} saniye bekleyip yeniden deneyin.` : " Birka\xE7 dakika sonra yeniden deneyin."}`,
    generic: "accessfy.ai iste\u011Fi tamamlayamad\u0131. Girdileri denetleyip yeniden deneyin; s\xFCrerse info@accessfy.ai adresine yaz\u0131n.",
    inputRejected: (code) => `accessfy.ai iste\u011Fi reddetti (${code}). Action girdilerini denetleyip yeniden deneyin.`
  },
  nl: {
    zero: "Let op: automatische controles vinden alleen criteria die een machine kan meten; 0 bevindingen betekent niet dat de pagina aan WCAG voldoet (toetsenbord, schermlezer en inhoud moeten door een persoon worden gecontroleerd).",
    locked: (n, url) => `${n} ${n === 1 ? "bevinding" : "bevindingen"} vergrendeld \u2014 upgrade uw abonnement om de details te zien: ${url}`,
    emptyPage: (n) => `De pagina leek leeg${n}: ze kon niet worden gemeten, dus er is geen score (een lege pagina slaagt nooit). Controleer of de pagina laadt zonder inloggen en zonder scriptfouten.`,
    elements: (n) => ` (${n} ${n === 1 ? "element" : "elementen"})`,
    gateServerExit: (ec) => `de server gaf exit_code=${ec} terug`,
    gateNoScore: "geen score (de controle leverde geen score op, dus de drempel kan niet worden gecontroleerd)",
    gateBelow: (sc, th) => `score ${sc} ligt onder de drempel ${th}`,
    gateCritical: (n) => `${n} ${n === 1 ? "kritieke overtreding" : "kritieke overtredingen"}`,
    gateRejected: (why) => `De server meldde geslaagd, maar de lokale poort wees het af: ${why}`,
    capNote: "\n\n> De samenvatting is ingekort vanwege de GitHub-limiet (1 MiB); de volledige resultaten staan in het accessfy.ai-dashboard.",
    title: (ok, level) => `## ${ok ? "\u2705" : "\u274C"} Accessfy-toegankelijkheidspoort \u2014 WCAG 2.2 ${level}`,
    threshold: (th) => `Minimale score: **${th}/100**`,
    watchLive: "Live bekijken in het dashboard",
    tableHead: "| URL | Score | Resultaat | Zekere overtredingen (poort) | Kritiek | Totaal bevindingen (inclusief heuristieken) |",
    scanError: "\u26A0\uFE0F Scanfout",
    passed: "\u2705 Geslaagd",
    failed: "\u274C Niet geslaagd",
    topCriteria: "### Vaakst niet gehaalde WCAG-criteria",
    onPages: (n) => `${n} ${n === 1 ? "pagina" : "pagina's"}`,
    details: "### Details van bevindingen (zelfde telling als de Chrome-extensie)",
    pageLine: (url, sc, total, open) => `**${url}** \u2014 score ${sc}, overtredingen ${total}, met details ${open}`,
    moreOpen: (n) => `- \u2026 nog ${n} open ${n === 1 ? "bevinding" : "bevindingen"} (SARIF / dashboardrapport)`,
    localGate: "### Lokale poortcontrole",
    scanErrors: "### Scanfouten",
    footer: '_De poort beslist alleen op basis van zekere (geautomatiseerde, deterministische) overtredingen. "Totaal bevindingen" omvat ook heuristische regels en komt overeen met het accessfy.ai-dashboardrapport. Elke scan is \xE9\xE9n pagina; op live sites kan dynamische inhoud (sliders, lazy loading) de score tussen scans met een paar punten laten verschuiven. 0 bevindingen betekent niet dat de pagina voldoet._',
    annScanError: "Accessfy: scanfout",
    annCritical: "Accessfy: kritieke overtreding",
    annBelow: "Accessfy: onder de drempel",
    annPassed: "Accessfy: geslaagd",
    annMore: (n) => ` (+${n} ${n === 1 ? "URL" : "URL's"} meer op dit niveau; zie de jobsamenvatting, GitHub toont maximaal 10 annotaties per niveau)`,
    badUrl: (label) => `${label} is geen geldig adres. Gebruik een volledig adres zoals https://app.accessfy.ai.`,
    onlyHttps: (label) => `${label}: alleen https:// wordt ondersteund.`,
    noCreds: (label) => `${label}: het adres mag geen gebruikersnaam of wachtwoord bevatten.`,
    httpsRemote: (label) => `${label}: gebruik https:// voor adressen die niet lokaal zijn (de API-sleutel wordt nooit als platte tekst verzonden). Lokale adressen: localhost, 127.0.0.1, [::1].`,
    keyExpired: "Uw API-sleutel is verlopen (sleutels zijn \xE9\xE9n jaar geldig). Maak een nieuwe sleutel aan in het dashboard onder Instellingen \u2192 API-sleutels en werk het geheim `ACCESSFY_API_KEY` bij.",
    keyInvalid: "De API-sleutel is niet geldig: hij is misschien verkeerd getypt, ingetrokken of verlopen (sleutels zijn \xE9\xE9n jaar geldig). Maak een nieuwe sleutel aan in het dashboard onder Instellingen \u2192 API-sleutels en werk het geheim `ACCESSFY_API_KEY` bij.",
    aaaPlan: "WCAG-niveau AAA zit niet in uw abonnement (daarvoor is het Pro-abonnement of hoger nodig). Gebruik `level: AA`, of upgrade via https://accessfy.ai/pricing.",
    ciPlan: "Uw abonnement bevat geen CI-controles (daarvoor is het Pro-abonnement of hoger nodig). Upgrade via https://accessfy.ai/pricing.",
    notVerified: (host) => `Deze site${host ? ` (${host})` : ""} is niet geverifieerd in uw accessfy.ai-account. Voeg de site toe in het dashboard en verifieer dat u de eigenaar bent.`,
    readOnly: "Uw account is alleen-lezen omdat er een betaling openstaat, dus nieuwe scans zijn gepauzeerd. Rond de betaling af in het dashboard onder Facturering.",
    forbidden: "U hebt geen toestemming om dit te doen. De eigenaar van deze API-sleutel heeft mogelijk geen toegang tot deze bron; controleer het account van de sleutel.",
    edgeBlocked: "De toegang werd geweigerd voordat het verzoek accessfy.ai bereikte (geen Accessfy-foutcode in het antwoord): een firewall of CDN blokkeert mogelijk de runner. Controleer het IP-adres van de runner en uw firewallregels.",
    scope: "Deze API-sleutel heeft niet de scope `audit:ci`. Maak in het dashboard onder Instellingen \u2192 API-sleutels een sleutel aan met de scope `audit:ci`.",
    quota: "Uw maandelijkse scantegoed is op. Upgrade via https://accessfy.ai/pricing of wacht tot het wordt vernieuwd.",
    runPages: (limit) => `${limit !== null ? `Uw abonnement scant maximaal ${limit} ${limit === 1 ? "pagina" : "pagina's"} per CI-run` : "De paginalimiet per CI-run van uw abonnement is bereikt"}. De overige pagina's zijn niet gescand en niet van uw maandtegoed afgetrokken. Verlaag \`max-pages\`, of upgrade via https://accessfy.ai/pricing.`,
    rate: (ra) => `Er zijn nu te veel verzoeken.${ra ? ` Wacht ${ra} ${ra === "1" ? "seconde" : "seconden"} en probeer het opnieuw.` : " Wacht een minuut en probeer het opnieuw."}`,
    engineOff: "De Accessfy-controle-engine staat uit op deze server. Probeer het later opnieuw; blijft het gebeuren, neem dan contact op met info@accessfy.ai.",
    unavailable: (ra) => `accessfy.ai is tijdelijk niet beschikbaar.${ra ? ` Wacht ${ra} ${ra === "1" ? "seconde" : "seconden"} en probeer het opnieuw.` : " Probeer het over een paar minuten opnieuw."}`,
    generic: "accessfy.ai kon het verzoek niet voltooien. Controleer de invoer en probeer het opnieuw; blijft het gebeuren, neem dan contact op met info@accessfy.ai.",
    inputRejected: (code) => `accessfy.ai heeft het verzoek geweigerd (${code}). Controleer de invoer van de action en probeer het opnieuw.`
  }
};
var actionLang = "en";
function setActionLang(lang) {
  actionLang = lang === "tr" || lang === "nl" ? lang : "en";
}
function libText() {
  return LIB_TEXT[actionLang];
}
var ZERO_FINDINGS_NOTE = LIB_TEXT.en.zero;
function formatToolScore(score2) {
  return formatScoreNumber(score2, actionLang);
}
function scoreOutputValue(score2) {
  return formatScoreNumber(score2, "en");
}
function describeScanReason(reason, elements) {
  if (reason !== "page_empty") return null;
  const t = libText();
  const n = typeof elements === "number" && Number.isFinite(elements) && elements >= 0 ? t.elements(Math.floor(elements)) : "";
  return t.emptyPage(n);
}
var SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
function resolveLocation(loc, artifacts) {
  if (!loc || loc.index === void 0) return loc;
  const { index, ...rest } = loc;
  const from = artifacts[index]?.location;
  const out = { ...rest };
  if (out.uri === void 0 && from?.uri !== void 0) out.uri = from.uri;
  if (out.uriBaseId === void 0 && from?.uriBaseId !== void 0) out.uriBaseId = from.uriBaseId;
  return out;
}
function resolveLocations(locs, artifacts) {
  if (!locs) return locs;
  return locs.map((l) => {
    const al = l.physicalLocation?.artifactLocation;
    if (!al || al.index === void 0) return l;
    return { ...l, physicalLocation: { ...l.physicalLocation, artifactLocation: resolveLocation(al, artifacts) } };
  });
}
function resolveArtifactIndexes(r, artifacts) {
  const out = { ...r };
  if (r.locations) out.locations = resolveLocations(r.locations, artifacts);
  if (r.relatedLocations) out.relatedLocations = resolveLocations(r.relatedLocations, artifacts);
  if (r.analysisTarget) out.analysisTarget = resolveLocation(r.analysisTarget, artifacts);
  return out;
}
var SARIF_MAX_RESULTS = 25e3;
var SARIF_MAX_GZIP_BYTES = 10 * 1024 * 1024;
var SARIF_GZIP_SAFETY = 0.95;
function levelRank(r) {
  switch (r.level) {
    case "error":
      return 0;
    case "warning":
    case void 0:
      return 1;
    case "note":
      return 2;
    default:
      return 3;
  }
}
function securitySeverity(r) {
  const raw = r.properties?.["security-severity"];
  const n = typeof raw === "string" || typeof raw === "number" ? Number(raw) : NaN;
  return Number.isFinite(n) ? n : 0;
}
function gzipSize(log) {
  return gzipSync(JSON.stringify(log)).length;
}
function limitSarif(log, maxResults = SARIF_MAX_RESULTS, maxGzipBytes = SARIF_MAX_GZIP_BYTES) {
  const run = log.runs[0];
  const all = run?.results ?? [];
  const total = all.length;
  const build = (n2) => ({ ...log, runs: [{ ...run, results: ranked.slice(0, n2) }, ...log.runs.slice(1)] });
  const ranked = all.map((r, i) => ({ r, i })).sort((a, b) => levelRank(a.r) - levelRank(b.r) || securitySeverity(b.r) - securitySeverity(a.r) || a.i - b.i).map((x) => x.r);
  if (!run) return { log, truncated: false, total: 0, kept: 0 };
  let n = Math.min(total, maxResults);
  let reason = total > maxResults ? "count" : void 0;
  const limit = Math.floor(maxGzipBytes * SARIF_GZIP_SAFETY);
  if (gzipSize(build(n)) > limit) {
    reason = "size";
    let lo = 0;
    let hi = n;
    while (hi - lo > 1) {
      const mid = lo + hi >> 1;
      if (gzipSize(build(mid)) <= limit) lo = mid;
      else hi = mid;
    }
    n = lo;
  }
  if (n === total) return { log, truncated: false, total, kept: total };
  return { log: build(n), truncated: true, total, kept: n, reason };
}
function normalizeScore(v) {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}
function safeCount(v) {
  return typeof v === "number" && Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0;
}
function minScore(scans) {
  const scores = scans.filter((s) => s.ok).map((s) => normalizeScore(s.score)).filter((n) => n !== null);
  return scores.length ? Math.min(...scores) : null;
}
function applyLocalGate(scan, opts) {
  if (!scan.ok || !scan.passed) return scan;
  const reasons = [];
  const ec = scan.exit_code;
  const t = libText();
  if (typeof ec === "number" && ec !== 0) reasons.push(t.gateServerExit(ec));
  const sc = normalizeScore(scan.score);
  if (sc === null) reasons.push(t.gateNoScore);
  else if (!(sc >= opts.threshold)) reasons.push(t.gateBelow(formatToolScore(sc), opts.threshold));
  const crit = safeCount(scan.critical_count);
  if (opts.failOnCritical && crit > 0) reasons.push(t.gateCritical(crit));
  if (!reasons.length) return scan;
  return { ...scan, passed: false, gate_reason: t.gateRejected(reasons.join("; ")) };
}
function mergeSarif(logs) {
  const rules = [];
  const ruleIndex = /* @__PURE__ */ new Map();
  const results = [];
  const seen = /* @__PURE__ */ new Set();
  const baseIds = {};
  let driverTemplate;
  for (const log of logs) {
    for (const run of log?.runs ?? []) {
      driverTemplate ??= run.tool.driver;
      for (const [k, v] of Object.entries(run.originalUriBaseIds ?? {})) if (!(k in baseIds)) baseIds[k] = v;
      const artifacts = run.artifacts ?? [];
      const localRules = run.tool.driver.rules ?? [];
      for (const rule of localRules) {
        if (!ruleIndex.has(rule.id)) {
          ruleIndex.set(rule.id, rules.length);
          rules.push(rule);
        }
      }
      for (const r0 of run.results ?? []) {
        const r = resolveArtifactIndexes(r0, artifacts);
        const ruleId = r.ruleId ?? (r.ruleIndex !== void 0 ? localRules[r.ruleIndex]?.id : void 0);
        const al = r.locations?.[0]?.physicalLocation?.artifactLocation;
        const uri = `${al?.uriBaseId ?? ""}|${al?.uri ?? ""}`;
        const fp = r.partialFingerprints ? JSON.stringify(r.partialFingerprints) : r.message.text;
        const key = `${ruleId}|${uri}|${fp}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const merged = { ...r, ruleId };
        if (ruleId !== void 0 && ruleIndex.has(ruleId)) merged.ruleIndex = ruleIndex.get(ruleId);
        else delete merged.ruleIndex;
        results.push(merged);
      }
    }
  }
  return {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { ...driverTemplate ?? { name: "Accessfy", informationUri: "https://accessfy.ai" }, rules } },
        results,
        ...Object.keys(baseIds).length ? { originalUriBaseIds: baseIds } : {}
      }
    ]
  };
}
function codeScanningSarif(log) {
  return relativizeWebUris(log);
}
function mdEscape(s) {
  return String(s).replace(/\r\n|\r|\n/g, " ").replace(/[\\`*_[\]()<>|~!&@]/g, "\\$&");
}
function clipText(s, max = 500) {
  const t = String(s ?? "");
  return t.length > max ? `${t.slice(0, max)}\u2026` : t;
}
var MAX_SUMMARY_BYTES = 9e5;
function capSummary(md, maxBytes = MAX_SUMMARY_BYTES) {
  if (Buffer.byteLength(md, "utf8") <= maxBytes) return md;
  const note = libText().capNote;
  const budget = maxBytes - Buffer.byteLength(note, "utf8");
  const out = [];
  let used = 0;
  for (const line of md.split("\n")) {
    const b = Buffer.byteLength(line, "utf8") + 1;
    if (used + b > budget) break;
    out.push(line);
    used += b;
  }
  return out.join("\n") + note;
}
var MAX_ANNOTATIONS_PER_LEVEL = 10;
function buildAnnotations(scans, describe2) {
  const tx = libText();
  const line = (s) => (describe2 ? describe2(s) : "") || s.summary;
  const all = scans.map((s) => {
    if (!s.ok) return { level: "error", title: tx.annScanError, message: `${s.url}: ${clipText(s.error ?? s.summary)}` };
    if (safeCount(s.critical_count) > 0) return { level: "error", title: tx.annCritical, message: `${s.url}: ${clipText(line(s))}` };
    if (!s.passed) return { level: "warning", title: tx.annBelow, message: `${s.url}: ${clipText(s.gate_reason ? describe2 ? `${s.gate_reason} \xB7 ${line(s)}` : s.gate_reason : line(s))}` };
    return { level: "notice", title: tx.annPassed, message: `${s.url}: ${clipText(line(s))}` };
  });
  const total = {};
  for (const a of all) total[a.level] = (total[a.level] ?? 0) + 1;
  const seen = {};
  const out = [];
  for (const a of all) {
    const n = seen[a.level] = (seen[a.level] ?? 0) + 1;
    const t = total[a.level];
    if (t <= MAX_ANNOTATIONS_PER_LEVEL || n < MAX_ANNOTATIONS_PER_LEVEL) out.push(a);
    else if (n === MAX_ANNOTATIONS_PER_LEVEL) out.push({ level: a.level, title: a.title, message: `${a.message}${tx.annMore(t - n)}` });
  }
  return out;
}
function escapeCommandData(s) {
  return s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}
function plainLogLine(s) {
  return String(s).replace(/\r?\n/g, " ").replace(/^(\s*)::/, "$1: :");
}
function escapeCommandProperty(s) {
  return escapeCommandData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");
}
function parseBooleanInput(raw) {
  const v = raw.trim().toLowerCase();
  if (v === "true") return true;
  if (v === "false") return false;
  return null;
}
function sarifCompleteness(scans) {
  const missing = scans.filter((s) => !s.ok || !s.sarif || !Array.isArray(s.sarif.runs) || s.sarif.runs.length === 0).map((s) => s.url);
  return { valid: missing.length === 0, missing };
}
function parseUrls(input2) {
  return input2.split(/\r?\n|,\s+/).map((u) => u.trim().replace(/,+$/, "").trim()).filter((u) => u.length > 0 && !u.startsWith("#"));
}
function parseThresholdInput(raw) {
  const v = raw.trim();
  if (!/^\d{1,3}(\.\d+)?$/.test(v)) return null;
  const n = Number(v);
  return n >= 0 && n <= 100 ? n : null;
}
function firstInvalidUrl(urls) {
  for (const raw of urls) {
    try {
      const u = new URL(raw);
      if (u.protocol !== "https:" && u.protocol !== "http:" || u.username || u.password) return raw;
    } catch {
      return raw;
    }
  }
  return null;
}
function safeWatchPath(p) {
  if (typeof p !== "string" || !p.startsWith("/") || p.startsWith("//")) return void 0;
  if (/[\\\u0000-\u001f\u007f\s]/.test(p)) return void 0;
  return p;
}
var DEFAULT_PANEL_URL = "https://app.accessfy.ai";
var MAX_RATE_LIMIT_RETRIES = 2;
var MAX_RETRY_WAIT_MS = 3e4;
var BRIDGE_RETRY_MAX_WAIT_MS = 61e3;
var SCAN_RETRY_MAX_WAIT_MS = 61e3;
var IDEMPOTENCY_CONFLICT_MAX_WAIT_MS = 61e3;
function ciScanUrl(base) {
  return `${base.replace(/\/+$/, "")}/api/audit/ci`;
}
function isLocalHostname(hostname) {
  return ["localhost", "127.0.0.1", "[::1]", "::1"].includes(hostname.trim().toLowerCase());
}
function assertSecureUrl(raw, label) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(libText().badUrl(label));
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error(libText().onlyHttps(label));
  if (u.username || u.password) throw new Error(libText().noCreds(label));
  if (u.protocol === "http:" && !isLocalHostname(u.hostname)) {
    throw new Error(libText().httpsRemote(label));
  }
  return raw.replace(/\/+$/, "");
}
function bridgeSessionsUrl(base) {
  return `${base.replace(/\/+$/, "")}/api/bridge/sessions`;
}
function bridgeEventsUrl(base, sessionId) {
  return `${bridgeSessionsUrl(base)}/${encodeURIComponent(sessionId)}/events`;
}
function bridgeCloseUrl(base, sessionId) {
  return `${bridgeSessionsUrl(base)}/${encodeURIComponent(sessionId)}/close`;
}
function retryDelayMs(retryAfter, attempt, maxWaitMs = MAX_RETRY_WAIT_MS) {
  const secs = Number(retryAfter);
  if (retryAfter != null && retryAfter !== "" && Number.isFinite(secs) && secs >= 0) return Math.min(secs * 1e3, maxWaitMs);
  if (retryAfter) {
    const at = Date.parse(retryAfter);
    if (Number.isFinite(at)) return Math.min(Math.max(at - Date.now(), 0), maxWaitMs);
  }
  return 1e3 * (attempt + 1);
}
var SAFE_CODE_RE = /^[A-Za-z0-9_.:-]{1,64}$/;
var SAFE_RETRY_AFTER_RE = /^\d{1,6}$/;
var CI_BRANCH_RE = /^[A-Za-z0-9._/@+-]{1,80}$/;
function safeCiBranch(raw) {
  return raw !== void 0 && CI_BRANCH_RE.test(raw) ? raw : null;
}
function describeHttpError(status, body, retryAfterRaw) {
  const retryAfter = retryAfterRaw != null && SAFE_RETRY_AFTER_RE.test(retryAfterRaw) ? retryAfterRaw : null;
  let code = "";
  let errorText = "";
  let feature = "";
  let host = "";
  let limit = null;
  try {
    const j = JSON.parse(body);
    if (typeof j.code === "string" && j.code !== "") code = j.code;
    else if (typeof j.error === "string") code = j.error;
    if (!SAFE_CODE_RE.test(code)) code = "";
    if (typeof j.error === "string") errorText = j.error;
    if (typeof j.feature === "string") feature = j.feature.slice(0, 40);
    if (typeof j.host === "string") host = j.host.slice(0, 253);
    if (typeof j.limit === "number" && Number.isInteger(j.limit) && j.limit > 0 && j.limit <= 1e5) limit = j.limit;
  } catch {
  }
  const t = libText();
  if (status === 401) return code === "api_key_expired" || /expired/i.test(errorText) ? t.keyExpired : t.keyInvalid;
  if (status === 403) {
    if (code.includes("run_page_limit")) return t.runPages(limit);
    if (code.includes("upgrade_required") && feature === "aaaLevel") return t.aaaPlan;
    if (code.includes("upgrade_required")) return t.ciPlan;
    if (code.includes("site_not_verified")) return t.notVerified(host);
    if (code.includes("account_read_only")) return t.readOnly;
    if (code === "forbidden") return t.forbidden;
    if (code === "") return t.edgeBlocked;
    return t.scope;
  }
  if (status === 429) return code === "quota_exceeded" ? t.quota : t.rate(retryAfter);
  if (status === 503 && code === "module_unavailable") return t.engineOff;
  if (status === 503) return t.unavailable(retryAfter);
  if (status >= 400 && status < 500 && code) return t.inputRejected(code);
  return t.generic;
}
async function errorCodeOf(res) {
  try {
    const j = await res.clone().json();
    return typeof j.error === "string" ? j.error : void 0;
  } catch {
    return void 0;
  }
}
async function acceptedCount(res) {
  try {
    const j = await res.json();
    return typeof j.accepted === "number" && Number.isInteger(j.accepted) && j.accepted > 0 ? j.accepted : 0;
  } catch {
    return 0;
  }
}
async function postWithRetry(doFetch, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), maxWaitMs = MAX_RETRY_WAIT_MS, opts = {}) {
  let conflictRetried = false;
  for (let attempt = 0; ; attempt++) {
    let res;
    try {
      res = await doFetch();
    } catch (err) {
      const name = err?.name;
      if (!opts.retryNetwork || attempt >= MAX_RATE_LIMIT_RETRIES || name === "TimeoutError" || name === "AbortError") throw err;
      await sleep(1e3 * (attempt + 1));
      continue;
    }
    if (res.status === 409 && !conflictRetried) {
      if (await errorCodeOf(res) === "idempotency_conflict") {
        const ra = res.headers.get("Retry-After");
        if (retryDelayMs(ra, 0, Number.POSITIVE_INFINITY) <= IDEMPOTENCY_CONFLICT_MAX_WAIT_MS) {
          conflictRetried = true;
          await sleep(retryDelayMs(ra, 0, IDEMPOTENCY_CONFLICT_MAX_WAIT_MS));
          attempt--;
          continue;
        }
      }
      return res;
    }
    const retryable = res.status === 429 || opts.retry503 === true && res.status === 503;
    if (!retryable || attempt >= MAX_RATE_LIMIT_RETRIES) return res;
    const code = await errorCodeOf(res);
    if (res.status === 429 && code === "quota_exceeded") return res;
    if (res.status === 503 && code === "module_unavailable") return res;
    const retryAfter = res.headers.get("Retry-After");
    if (retryDelayMs(retryAfter, attempt, Number.POSITIVE_INFINITY) > maxWaitMs) return res;
    await sleep(retryDelayMs(retryAfter, attempt, maxWaitMs));
  }
}

// ../mcp-server/src/advanced/fingerprint.ts
import { createHash } from "node:crypto";
var FINGERPRINT_VERSION = "afy-fp/1";
var POSITIONAL_PSEUDO = /:(?:nth-child|nth-of-type|nth-last-child|nth-last-of-type)\([^)]*\)|:(?:first|last|only)-(?:child|of-type)/g;
var GENERATED_CLASS = /\.(?:css-[a-z0-9]{5,}|sc-[A-Za-z0-9]{5,}|jsx-\d{3,}|svelte-[a-z0-9]{5,}|[A-Za-z][\w-]*_[A-Za-z][\w-]*__(?=[\w-]*\d)[A-Za-z0-9_-]{5})(?![\w-])/g;
function normalizeSelector(raw) {
  let s = String(raw ?? "").trim();
  s = s.replace(POSITIONAL_PSEUDO, "");
  s = s.replace(GENERATED_CLASS, "");
  s = s.replace(/\s*([>+~])\s*/g, "$1");
  s = s.replace(/\s+/g, " ");
  return s.trim();
}
function pagePath(url) {
  try {
    const u = new URL(url);
    let p = u.pathname || "/";
    if (p.length > 1) p = p.replace(/\/+$/, "") || "/";
    return p;
  } catch {
    return String(url ?? "");
  }
}
function sha256(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}
function openFingerprint(rule, selector, url) {
  return sha256(`${FINGERPRINT_VERSION}|open|${rule}|${normalizeSelector(selector)}|${pagePath(url)}`);
}
function lockedFingerprint(severity, ordinal, url) {
  return sha256(`${FINGERPRINT_VERSION}|locked|${severity}|${ordinal}|${pagePath(url)}`);
}
function disambiguate(fps) {
  const seen = /* @__PURE__ */ new Map();
  return fps.map((fp) => {
    const n = (seen.get(fp) ?? 0) + 1;
    seen.set(fp, n);
    return n === 1 ? fp : `${fp}#${n}`;
  });
}

// ../mcp-server/src/advanced/severity.ts
var SEVERITIES = ["critical", "serious", "moderate", "minor"];
function severityRank(s) {
  return SEVERITIES.length - SEVERITIES.indexOf(s);
}
var SARIF_LEVEL_TO_SEVERITY = { error: "serious", warning: "moderate", note: "minor", none: "minor" };
function isSeverity(v) {
  return typeof v === "string" && SEVERITIES.includes(v);
}
function normalizeSeverity(v, sarifLevel2) {
  const s = typeof v === "string" ? v.trim().toLowerCase() : "";
  if (isSeverity(s)) return s;
  if (typeof sarifLevel2 === "string" && SARIF_LEVEL_TO_SEVERITY[sarifLevel2]) return SARIF_LEVEL_TO_SEVERITY[sarifLevel2];
  return "moderate";
}
function parseFailOn(raw) {
  const v = raw.trim().toLowerCase();
  if (v === "none") return "none";
  return isSeverity(v) ? v : null;
}
function atOrAbove(s, threshold) {
  return severityRank(s) >= severityRank(threshold);
}
function emptyCounts() {
  return { critical: 0, serious: 0, moderate: 0, minor: 0 };
}

// ../mcp-server/src/advanced/sitemap.ts
import { gunzipSync } from "node:zlib";
var MAX_SITEMAP_URLS = 5e4;
var MAX_SITEMAP_BYTES = 50 * 1024 * 1024;
var MAX_CHILD_SITEMAPS = 50;
var ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
function decodeXmlText(s) {
  const cdata = /^<!\[CDATA\[([\s\S]*?)\]\]>$/.exec(s.trim());
  if (cdata) return (cdata[1] ?? "").trim();
  return s.replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g, (m, e) => {
    if (e.startsWith("#x")) return safeCodePoint(parseInt(e.slice(2), 16)) ?? m;
    if (e.startsWith("#")) return safeCodePoint(parseInt(e.slice(1), 10)) ?? m;
    return ENTITIES[e] ?? m;
  }).trim();
}
function safeCodePoint(n) {
  return Number.isFinite(n) && n > 0 && n <= 1114111 ? String.fromCodePoint(n) : null;
}
function parseSitemapXml(xml, max = MAX_SITEMAP_URLS) {
  const text = xml.replace(/<!--[\s\S]*?-->/g, "");
  const root = /<(?:[A-Za-z_][\w.-]*:)?(urlset|sitemapindex)[\s>]/.exec(text);
  const kind = root ? root[1] : "unknown";
  const locs = [];
  const re = /<(?:[A-Za-z_][\w.-]*:)?loc\s*>([\s\S]*?)<\/(?:[A-Za-z_][\w.-]*:)?loc\s*>/g;
  let m;
  while ((m = re.exec(text)) !== null && locs.length < max) {
    const v = decodeXmlText(m[1] ?? "");
    if (v) locs.push(v);
  }
  return { kind, locs };
}
function decodeSitemapBody(bytes) {
  const isGzip = bytes.length >= 2 && bytes[0] === 31 && bytes[1] === 139;
  const raw = isGzip ? gunzipSync(bytes, { maxOutputLength: MAX_SITEMAP_BYTES }) : Buffer.from(bytes);
  if (raw.length > MAX_SITEMAP_BYTES) throw new Error("sitemap larger than 50 MB");
  return raw.toString("utf8");
}
function fetched(r, url) {
  return r instanceof Uint8Array ? { bytes: r, url } : r;
}
function siteHost(host) {
  return host.toLowerCase().replace(/^www\./, "");
}
function sameSite(hostA, hostB) {
  const a = siteHost(hostA);
  const b = siteHost(hostB);
  return a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`);
}
function sameHostHttp(u, hosts) {
  try {
    const p = new URL(u);
    return (p.protocol === "https:" || p.protocol === "http:") && hosts.has(siteHost(p.host));
  } catch {
    return false;
  }
}
function hostLabel(u) {
  try {
    const p = new URL(u);
    return p.protocol === "https:" || p.protocol === "http:" ? p.host : p.protocol.replace(/:$/, "");
  } catch {
    return "invalid";
  }
}
async function collectSitemapUrls(rootUrl, fetcher, opts = {}) {
  const maxUrls = Math.min(opts.maxUrls ?? MAX_SITEMAP_URLS, MAX_SITEMAP_URLS);
  const maxSitemaps = opts.maxSitemaps ?? MAX_CHILD_SITEMAPS;
  const hosts = /* @__PURE__ */ new Set([siteHost(new URL(rootUrl).host)]);
  const seen = /* @__PURE__ */ new Set();
  const urls = [];
  let skipped = 0;
  const skippedHosts = [];
  let redirectedTo;
  const skip = (loc) => {
    skipped += 1;
    const h = hostLabel(loc);
    if (skippedHosts.length < 3 && !skippedHosts.includes(h)) skippedHosts.push(h);
  };
  let sitemapsRead = 0;
  let truncated = false;
  const queue = [{ url: rootUrl, depth: 0 }];
  const visited = /* @__PURE__ */ new Set();
  while (queue.length && urls.length < maxUrls) {
    const next = queue.shift();
    if (visited.has(next.url)) continue;
    visited.add(next.url);
    if (sitemapsRead >= maxSitemaps + 1) {
      truncated = true;
      break;
    }
    let parsed;
    try {
      const got = fetched(await fetcher(next.url), next.url);
      if (next.depth === 0 && got.url !== next.url) {
        redirectedTo = got.url;
        hosts.add(siteHost(new URL(got.url).host));
      }
      parsed = parseSitemapXml(decodeSitemapBody(got.bytes), maxUrls - urls.length + 1);
    } catch (err) {
      if (next.depth === 0) throw err;
      continue;
    }
    sitemapsRead += 1;
    if (parsed.kind === "sitemapindex") {
      if (next.depth >= 2) continue;
      for (const loc of parsed.locs) {
        if (sameHostHttp(loc, hosts)) queue.push({ url: loc, depth: next.depth + 1 });
        else skip(loc);
      }
      continue;
    }
    for (const loc of parsed.locs) {
      if (!sameHostHttp(loc, hosts)) {
        skip(loc);
        continue;
      }
      if (seen.has(loc)) continue;
      if (urls.length >= maxUrls) {
        truncated = true;
        break;
      }
      seen.add(loc);
      urls.push(loc);
    }
  }
  if (queue.length && urls.length >= maxUrls) truncated = true;
  return { urls, sitemapsRead, skipped, skippedHosts, truncated, ...redirectedTo ? { redirectedTo } : {} };
}
var MAX_SITEMAP_REDIRECTS = 5;
function assertSitemapScheme(u) {
  const local = u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]";
  if (u.protocol !== "https:" && !(local && u.protocol === "http:")) throw new Error("sitemap URL must use https://");
}
function httpSitemapFetcher(fetchImpl = fetch, timeoutMs = 3e4) {
  return async (url) => {
    const first = new URL(url);
    assertSitemapScheme(first);
    let current2 = first;
    let res;
    for (let hop = 0; ; hop++) {
      res = await fetchImpl(current2.toString(), { headers: { Accept: "application/xml, text/xml, */*" }, redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
      if (res.status < 300 || res.status > 399 || res.status === 304) break;
      const loc = res.headers.get("location");
      if (!loc) throw new Error("the site redirected the sitemap without a target address; check the URL in a browser");
      if (hop >= MAX_SITEMAP_REDIRECTS) throw new Error(`the sitemap redirected more than ${MAX_SITEMAP_REDIRECTS} times; give its final address`);
      const next = new URL(loc, current2);
      assertSitemapScheme(next);
      if (!sameSite(first.host, next.host)) {
        throw new Error(`the sitemap redirects to another site (${next.host}); only redirects within the same site (for example example.com and www.example.com) are followed. Give the sitemap address on ${next.host} directly if that is your site`);
      }
      current2 = next;
    }
    if (!res.ok) throw new Error(res.status === 404 || res.status === 410 ? "the sitemap was not found at this address; check the URL" : "the site did not return the sitemap; check that the URL opens in a browser and try again");
    const len = Number(res.headers.get("content-length") ?? "0");
    if (len > MAX_SITEMAP_BYTES) throw new Error("sitemap larger than 50 MB");
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.length > MAX_SITEMAP_BYTES) throw new Error("sitemap larger than 50 MB");
    return { bytes: buf, url: current2.toString() };
  };
}

// ../mcp-server/src/advanced/config.ts
var RC_FILE = ".accessfyrc.json";
var PACKAGE_FIELD = "accessfy";
var ConfigError = class extends Error {
  constructor(file, message) {
    super(`${file}: ${message}`);
    this.file = file;
    this.name = "ConfigError";
  }
};
var KEYS = /* @__PURE__ */ new Set(["$schema", "level", "ignore", "failOn", "minScore", "baseline", "urls", "sitemap", "maxPages"]);
var IGNORE_KEYS = /* @__PURE__ */ new Set(["rules", "selectors", "paths"]);
var isObj2 = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
var MAX_IGNORE_ENTRIES = 200;
var MAX_PATTERN_LENGTH = 512;
function strings(file, name, v, limits = {}) {
  if (!Array.isArray(v) || !v.every((x) => typeof x === "string" && x.trim() !== "")) throw new ConfigError(file, `"${name}" must be a list of non-empty strings`);
  if (limits.max !== void 0 && v.length > limits.max) throw new ConfigError(file, `"${name}" can have at most ${limits.max} entries`);
  const out = v.map((x) => x.trim());
  if (limits.maxLength !== void 0 && out.some((x) => x.length > limits.maxLength)) throw new ConfigError(file, `"${name}" entries can be at most ${limits.maxLength} characters long`);
  return out;
}
function validateConfig(raw, file) {
  if (!isObj2(raw)) throw new ConfigError(file, "settings must be a JSON object");
  for (const k of Object.keys(raw)) if (!KEYS.has(k)) throw new ConfigError(file, `unknown setting "${k}" (allowed: ${[...KEYS].filter((x) => x !== "$schema").join(", ")})`);
  const out = { ignore: { rules: [], selectors: [], paths: [] } };
  if (raw.level !== void 0) {
    const v = typeof raw.level === "string" ? raw.level.toUpperCase() : "";
    if (v !== "A" && v !== "AA" && v !== "AAA") throw new ConfigError(file, `"level" must be A, AA or AAA`);
    out.level = v;
  }
  if (raw.ignore !== void 0) {
    if (!isObj2(raw.ignore)) throw new ConfigError(file, `"ignore" must be an object with rules, selectors and/or paths`);
    for (const k of Object.keys(raw.ignore)) if (!IGNORE_KEYS.has(k)) throw new ConfigError(file, `unknown key "ignore.${k}" (allowed: rules, selectors, paths)`);
    const ig = raw.ignore;
    const lim = { max: MAX_IGNORE_ENTRIES, maxLength: MAX_PATTERN_LENGTH };
    if (ig.rules !== void 0) out.ignore.rules = strings(file, "ignore.rules", ig.rules, lim);
    if (ig.selectors !== void 0) out.ignore.selectors = strings(file, "ignore.selectors", ig.selectors, lim);
    if (ig.paths !== void 0) {
      out.ignore.paths = strings(file, "ignore.paths", ig.paths, lim);
      for (const p of out.ignore.paths) if (!p.startsWith("/")) throw new ConfigError(file, `"ignore.paths" entries must start with "/" (got "${p}")`);
    }
  }
  if (raw.failOn !== void 0) {
    const v = typeof raw.failOn === "string" ? parseFailOn(raw.failOn) : null;
    if (v === null) throw new ConfigError(file, `"failOn" must be critical, serious, moderate, minor or none`);
    out.failOn = v;
  }
  if (raw.minScore !== void 0) {
    if (typeof raw.minScore !== "number" || !Number.isFinite(raw.minScore) || raw.minScore < 0 || raw.minScore > 100) throw new ConfigError(file, `"minScore" must be a number from 0 to 100`);
    out.minScore = raw.minScore;
  }
  if (raw.baseline !== void 0) {
    if (typeof raw.baseline !== "string" || raw.baseline.trim() === "") throw new ConfigError(file, `"baseline" must be a file path`);
    out.baseline = raw.baseline.trim();
  }
  if (raw.urls !== void 0) out.urls = strings(file, "urls", raw.urls, { max: MAX_SITEMAP_URLS });
  if (raw.sitemap !== void 0) {
    if (typeof raw.sitemap !== "string" || raw.sitemap.trim() === "") throw new ConfigError(file, `"sitemap" must be a URL`);
    out.sitemap = raw.sitemap.trim();
  }
  if (raw.maxPages !== void 0) {
    if (typeof raw.maxPages !== "number" || !Number.isInteger(raw.maxPages) || raw.maxPages < 1 || raw.maxPages > MAX_SITEMAP_URLS) throw new ConfigError(file, `"maxPages" must be a whole number from 1 to ${MAX_SITEMAP_URLS}`);
    out.maxPages = raw.maxPages;
  }
  return out;
}
function dirname(p) {
  const i = Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\"));
  return i <= 0 ? i === 0 ? p.slice(0, 1) : "." : p.slice(0, i);
}
function join(dir, name) {
  return dir.endsWith("/") || dir.endsWith("\\") ? `${dir}${name}` : `${dir}/${name}`;
}
function parseJson(text, file) {
  try {
    return JSON.parse(text);
  } catch {
    throw new ConfigError(file, "not valid JSON");
  }
}
function resolveRelative(configFile, p) {
  if (/^(?:[A-Za-z]:[\\/]|\/)/.test(p)) return p;
  return join(dirname(configFile), p);
}
async function loadConfig(read, opts) {
  const empty = { config: { ignore: { rules: [], selectors: [], paths: [] } }, file: null, fromPackageJson: false };
  if (opts.explicit) {
    const text = await read(opts.explicit);
    if (text === null) throw new ConfigError(opts.explicit, "file not found");
    return { config: withResolvedBaseline(validateConfig(parseJson(text, opts.explicit), opts.explicit), opts.explicit), file: opts.explicit, fromPackageJson: false };
  }
  let dir = opts.startDir;
  for (let depth = 0; depth < (opts.maxDepth ?? 32); depth++) {
    const rc = join(dir, RC_FILE);
    const rcText = await read(rc);
    if (rcText !== null) return { config: withResolvedBaseline(validateConfig(parseJson(rcText, rc), rc), rc), file: rc, fromPackageJson: false };
    const pkg = join(dir, "package.json");
    const pkgText = await read(pkg);
    if (pkgText !== null) {
      const parsed = parseJson(pkgText, pkg);
      if (isObj2(parsed) && parsed[PACKAGE_FIELD] !== void 0) {
        return { config: withResolvedBaseline(validateConfig(parsed[PACKAGE_FIELD], `${pkg} \u2192 "${PACKAGE_FIELD}"`), pkg), file: pkg, fromPackageJson: true };
      }
    }
    const parent = dirname(dir);
    if (parent === dir || parent === ".") break;
    dir = parent;
  }
  return empty;
}
function withResolvedBaseline(c, file) {
  return c.baseline ? { ...c, baseline: resolveRelative(file, c.baseline) } : c;
}
function configActivatesCi(c) {
  return c.failOn !== void 0 || c.minScore !== void 0 || c.baseline !== void 0 || (c.urls?.length ?? 0) > 0 || c.sitemap !== void 0 || c.maxPages !== void 0 || c.ignore.rules.length + c.ignore.selectors.length + c.ignore.paths.length > 0;
}
function globTokens(glob, segment) {
  const out = [];
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c !== "*") {
      out.push({ kind: "lit", ch: c });
      continue;
    }
    let crossSlash = !segment;
    if (glob[i + 1] === "*") {
      crossSlash = true;
      i++;
    }
    const last = out[out.length - 1];
    if (last && last.kind === "star") last.crossSlash = last.crossSlash || crossSlash;
    else out.push({ kind: "star", crossSlash });
  }
  return out;
}
function compileGlob(glob, segment) {
  const toks = globTokens(glob, segment);
  const n = toks.length;
  const close = (set) => {
    for (let j = 0; j < n; j++) if (set[j] && toks[j].kind === "star") set[j + 1] = 1;
  };
  return {
    test(text) {
      let cur = new Uint8Array(n + 1);
      cur[0] = 1;
      close(cur);
      for (let i = 0; i < text.length; i++) {
        const ch = text[i];
        const next = new Uint8Array(n + 1);
        let any = false;
        for (let j = 0; j < n; j++) {
          if (!cur[j]) continue;
          const t = toks[j];
          if (t.kind === "lit") {
            if (t.ch === ch) {
              next[j + 1] = 1;
              any = true;
            }
          } else if (t.crossSlash || ch !== "/") {
            next[j] = 1;
            any = true;
          }
        }
        if (!any) return false;
        close(next);
        cur = next;
      }
      return cur[n] === 1;
    }
  };
}
function ignoreMatcher(ig) {
  const rules = new Set(ig.rules.map((r) => r.toLowerCase()));
  const selectors = ig.selectors.map((s) => s.includes("*") ? compileGlob(normalizeSelector(s), false) : normalizeSelector(s));
  const paths = ig.paths.map((p) => compileGlob(p.length > 1 ? p.replace(/\/+$/, "") : p, true));
  const empty = rules.size + selectors.length + paths.length === 0;
  return {
    empty,
    matches(f) {
      if (empty) return false;
      const path = pagePath(f.url);
      if (paths.some((re) => re.test(path))) return true;
      if (f.locked) return false;
      if (f.rule && rules.has(f.rule.toLowerCase())) return true;
      const sel = normalizeSelector(f.selector);
      return sel !== "" && selectors.some((m) => typeof m === "string" ? m === sel : m.test(sel));
    }
  };
}
function applyIgnore(pages, ig) {
  const m = ignoreMatcher(ig);
  if (m.empty) return [...pages];
  return pages.map((p) => {
    let n = 0;
    const findings = p.findings.map((f) => {
      if (!m.matches(f)) return f;
      n += 1;
      return { ...f, ignored: true };
    });
    return { ...p, findings, ignoredCount: n };
  });
}

// ../mcp-server/src/advanced/diff.ts
var minOf = (xs) => {
  const s = xs.filter((x) => typeof x === "number");
  return s.length ? Math.min(...s) : null;
};
var round1 = (n) => Math.round(n * 10) / 10;
function sortFindings(list) {
  return [...list].sort(
    (a, b) => severityRank(b.severity) - severityRank(a.severity) || Number(a.locked) - Number(b.locked) || a.path.localeCompare(b.path) || a.rule.localeCompare(b.rule) || a.fp.localeCompare(b.fp)
  );
}
function diffSnapshots(prev, curr) {
  const prevPages = new Map(prev.pages.map((p) => [p.path, p]));
  const comparable = /* @__PURE__ */ new Set();
  const skipped = [];
  const pages = [];
  for (const p of curr.pages) {
    const before = prevPages.get(p.path);
    if (!p.comparable || before && !before.comparable) {
      skipped.push(p.path);
      continue;
    }
    comparable.add(p.path);
    const delta = before && before.score !== null && p.score !== null ? round1(p.score - before.score) : null;
    pages.push({ path: p.path, before: before?.score ?? null, after: p.score, delta, added: !before });
  }
  const inScope = (f) => comparable.has(f.path);
  const prevOpen = prev.findings.filter((f) => inScope(f) && !f.locked);
  const currOpen = curr.findings.filter((f) => inScope(f) && !f.locked);
  const prevFps = new Set(prevOpen.map((f) => f.fp));
  const currFps = new Set(currOpen.map((f) => f.fp));
  const persisting = currOpen.filter((f) => prevFps.has(f.fp));
  const hiddenOf = (snap) => {
    const m = /* @__PURE__ */ new Map();
    for (const p of snap.pages) if (comparable.has(p.path)) m.set(p.path, { bySev: /* @__PURE__ */ new Map(), notListed: p.notListed ?? 0, total: p.notListed ?? 0 });
    for (const f of snap.findings) {
      if (!inScope(f)) continue;
      const c = m.get(f.path);
      if (!c) continue;
      c.total += 1;
      if (f.locked) c.bySev.set(f.severity, (c.bySev.get(f.severity) ?? 0) + 1);
    }
    return m;
  };
  const prevHidden = hiddenOf(prev);
  const currHidden = hiddenOf(curr);
  const capacity = (from, to) => {
    const m = /* @__PURE__ */ new Map();
    for (const [path, a] of from) {
      const b = to.get(path);
      const bySev = /* @__PURE__ */ new Map();
      for (const [sev, n] of a.bySev) bySev.set(sev, Math.max(0, n - (b?.bySev.get(sev) ?? 0)));
      m.set(path, { bySev, generic: Math.max(0, a.notListed - (b?.notListed ?? 0)) });
    }
    return m;
  };
  const absorb = (cands, cap2, mustKeep) => {
    const kept = [];
    let absorbed = 0;
    const left = /* @__PURE__ */ new Map();
    for (const f of cands) left.set(f.path, (left.get(f.path) ?? 0) + 1);
    const absorbedOn = /* @__PURE__ */ new Map();
    for (const f of sortFindings(cands)) {
      const c = cap2.get(f.path);
      const room = (left.get(f.path) ?? 0) - (mustKeep.get(f.path) ?? 0) - (absorbedOn.get(f.path) ?? 0);
      const sev = c?.bySev.get(f.severity) ?? 0;
      if (c && room > 0 && sev > 0) {
        c.bySev.set(f.severity, sev - 1);
        absorbedOn.set(f.path, (absorbedOn.get(f.path) ?? 0) + 1);
        absorbed += 1;
      } else if (c && room > 0 && c.generic > 0) {
        c.generic -= 1;
        absorbedOn.set(f.path, (absorbedOn.get(f.path) ?? 0) + 1);
        absorbed += 1;
      } else kept.push(f);
    }
    return { kept, absorbed };
  };
  const growth = (from, to) => {
    const m = /* @__PURE__ */ new Map();
    for (const [path, b] of to) {
      const a = from.get(path);
      if (a) m.set(path, Math.max(0, b.total - a.total));
    }
    return m;
  };
  const newSide = absorb(currOpen.filter((f) => !prevFps.has(f.fp)), capacity(prevHidden, currHidden), growth(prevHidden, currHidden));
  const fixedSide = absorb(prevOpen.filter((f) => !currFps.has(f.fp)), capacity(currHidden, prevHidden), growth(currHidden, prevHidden));
  const newFindings = newSide.kept;
  const fixedFindings2 = fixedSide.kept;
  const currHiddenCount = curr.pages.filter((p) => comparable.has(p.path)).reduce((n, p) => n + p.lockedCount + (p.notListed ?? 0), 0);
  const scoreBefore = minOf(pages.filter((p) => !p.added).map((p) => p.before));
  const scoreAfter = minOf(pages.map((p) => p.after));
  return {
    newFindings: sortFindings(newFindings),
    fixedFindings: sortFindings(fixedFindings2),
    persisting: sortFindings(persisting),
    pages,
    scoreBefore,
    scoreAfter,
    scoreDelta: scoreBefore !== null && scoreAfter !== null ? round1(scoreAfter - scoreBefore) : null,
    lockedAfter: curr.pages.filter((p) => comparable.has(p.path)).reduce((n, p) => n + p.lockedCount, 0),
    skippedPaths: skipped,
    uncomparable: currHiddenCount + newSide.absorbed
  };
}

// ../mcp-server/src/advanced/pool.ts
var DEFAULT_CONCURRENCY = 3;
var MAX_CONCURRENCY = 10;
var RateLimitedError = class extends Error {
  constructor(retryAfterMs, message = "rate limited") {
    super(message);
    this.retryAfterMs = retryAfterMs;
    this.name = "RateLimitedError";
  }
};
var StopError = class extends Error {
  constructor(reason, message) {
    super(message);
    this.reason = reason;
    this.name = "StopError";
  }
};
async function runPool(items, worker, opts = {}) {
  const concurrency = Math.max(1, Math.min(MAX_CONCURRENCY, Math.floor(opts.concurrency ?? DEFAULT_CONCURRENCY)));
  const maxRequeue = opts.maxRequeue ?? 2;
  const maxWaitMs = opts.maxWaitMs ?? 61e3;
  const sleep = opts.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  const outcomes = items.map(() => ({ status: "skipped" }));
  const queue = items.map((_, i) => i);
  const requeues = /* @__PURE__ */ new Map();
  let stopped = null;
  let pause = null;
  const runOne = async () => {
    for (; ; ) {
      if (pause) await pause;
      if (stopped) return;
      const idx = queue.shift();
      if (idx === void 0) return;
      try {
        outcomes[idx] = { status: "done", value: await worker(items[idx], idx) };
      } catch (err) {
        const e = err instanceof Error ? err : new Error(String(err));
        if (e instanceof StopError) {
          outcomes[idx] = { status: "stopped", reason: e.reason, error: e };
          if (!stopped) stopped = { reason: e.reason, error: e };
          return;
        }
        if (e instanceof RateLimitedError) {
          const n = requeues.get(idx) ?? 0;
          if (n < maxRequeue && e.retryAfterMs <= maxWaitMs) {
            requeues.set(idx, n + 1);
            queue.unshift(idx);
            if (!pause) {
              const ms = Math.max(0, e.retryAfterMs);
              opts.onWait?.(ms);
              pause = sleep(ms).then(() => {
                pause = null;
              });
            }
            continue;
          }
        }
        outcomes[idx] = { status: "error", error: e };
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, Math.max(1, items.length)) }, () => runOne()));
  return { outcomes, stopped };
}

// ../mcp-server/src/advanced/errors.ts
var DEFAULT_RETRY_AFTER_MS = 3e4;
function classifyFailure(f) {
  const text = `${f.code ?? ""} ${f.message}`;
  if (f.status === 402 || f.code === "quota_exceeded" || f.status === 429 && /quota_exceeded/.test(text)) return new StopError("quota", f.message);
  if (f.status === 429) {
    const fromMsg = /(\d{1,6})\s*(?:sn|s\b|seconds?)/i.exec(f.message);
    const ms = f.retryAfterMs ?? (fromMsg ? Number(fromMsg[1]) * 1e3 : DEFAULT_RETRY_AFTER_MS);
    return new RateLimitedError(ms, f.message);
  }
  if (f.status === 403 && /run_page_limit/.test(text)) return new StopError("run_pages", f.message);
  if (f.status === 403 && /upgrade_required/.test(text)) return new StopError("plan", f.message);
  if (f.status === 401 || f.status === 403 && /insufficient_scope|account_read_only|kapsam|scope/i.test(text)) return new StopError("auth", f.message);
  return new Error(f.message);
}

// ../mcp-server/src/vendor/report-kit/wcag.ts
var SC_TABLE = {
  "1.1.1": ["A", "Non-text Content"],
  "1.2.1": ["A", "Audio-only and Video-only (Prerecorded)"],
  "1.2.2": ["A", "Captions (Prerecorded)"],
  "1.2.3": ["A", "Audio Description or Media Alternative (Prerecorded)"],
  "1.2.4": ["AA", "Captions (Live)"],
  "1.2.5": ["AA", "Audio Description (Prerecorded)"],
  "1.2.6": ["AAA", "Sign Language (Prerecorded)"],
  "1.2.7": ["AAA", "Extended Audio Description (Prerecorded)"],
  "1.2.8": ["AAA", "Media Alternative (Prerecorded)"],
  "1.2.9": ["AAA", "Audio-only (Live)"],
  "1.3.1": ["A", "Info and Relationships"],
  "1.3.2": ["A", "Meaningful Sequence"],
  "1.3.3": ["A", "Sensory Characteristics"],
  "1.3.4": ["AA", "Orientation"],
  "1.3.5": ["AA", "Identify Input Purpose"],
  "1.3.6": ["AAA", "Identify Purpose"],
  "1.4.1": ["A", "Use of Color"],
  "1.4.2": ["A", "Audio Control"],
  "1.4.3": ["AA", "Contrast (Minimum)"],
  "1.4.4": ["AA", "Resize Text"],
  "1.4.5": ["AA", "Images of Text"],
  "1.4.6": ["AAA", "Contrast (Enhanced)"],
  "1.4.7": ["AAA", "Low or No Background Audio"],
  "1.4.8": ["AAA", "Visual Presentation"],
  "1.4.9": ["AAA", "Images of Text (No Exception)"],
  "1.4.10": ["AA", "Reflow"],
  "1.4.11": ["AA", "Non-text Contrast"],
  "1.4.12": ["AA", "Text Spacing"],
  "1.4.13": ["AA", "Content on Hover or Focus"],
  "2.1.1": ["A", "Keyboard"],
  "2.1.2": ["A", "No Keyboard Trap"],
  "2.1.3": ["AAA", "Keyboard (No Exception)"],
  "2.1.4": ["A", "Character Key Shortcuts"],
  "2.2.1": ["A", "Timing Adjustable"],
  "2.2.2": ["A", "Pause, Stop, Hide"],
  "2.2.3": ["AAA", "No Timing"],
  "2.2.4": ["AAA", "Interruptions"],
  "2.2.5": ["AAA", "Re-authenticating"],
  "2.2.6": ["AAA", "Timeouts"],
  "2.3.1": ["A", "Three Flashes or Below Threshold"],
  "2.3.2": ["AAA", "Three Flashes"],
  "2.3.3": ["AAA", "Animation from Interactions"],
  "2.4.1": ["A", "Bypass Blocks"],
  "2.4.2": ["A", "Page Titled"],
  "2.4.3": ["A", "Focus Order"],
  "2.4.4": ["A", "Link Purpose (In Context)"],
  "2.4.5": ["AA", "Multiple Ways"],
  "2.4.6": ["AA", "Headings and Labels"],
  "2.4.7": ["AA", "Focus Visible"],
  "2.4.8": ["AAA", "Location"],
  "2.4.9": ["AAA", "Link Purpose (Link Only)"],
  "2.4.10": ["AAA", "Section Headings"],
  "2.4.11": ["AA", "Focus Not Obscured (Minimum)"],
  "2.4.12": ["AAA", "Focus Not Obscured (Enhanced)"],
  "2.4.13": ["AAA", "Focus Appearance"],
  "2.5.1": ["A", "Pointer Gestures"],
  "2.5.2": ["A", "Pointer Cancellation"],
  "2.5.3": ["A", "Label in Name"],
  "2.5.4": ["A", "Motion Actuation"],
  "2.5.5": ["AAA", "Target Size (Enhanced)"],
  "2.5.6": ["AAA", "Concurrent Input Mechanisms"],
  "2.5.7": ["AA", "Dragging Movements"],
  "2.5.8": ["AA", "Target Size (Minimum)"],
  "3.1.1": ["A", "Language of Page"],
  "3.1.2": ["AA", "Language of Parts"],
  "3.1.3": ["AAA", "Unusual Words"],
  "3.1.4": ["AAA", "Abbreviations"],
  "3.1.5": ["AAA", "Reading Level"],
  "3.1.6": ["AAA", "Pronunciation"],
  "3.2.1": ["A", "On Focus"],
  "3.2.2": ["A", "On Input"],
  "3.2.3": ["AA", "Consistent Navigation"],
  "3.2.4": ["AA", "Consistent Identification"],
  "3.2.5": ["AAA", "Change on Request"],
  "3.2.6": ["A", "Consistent Help"],
  "3.3.1": ["A", "Error Identification"],
  "3.3.2": ["A", "Labels or Instructions"],
  "3.3.3": ["AA", "Error Suggestion"],
  "3.3.4": ["AA", "Error Prevention (Legal, Financial, Data)"],
  "3.3.5": ["AAA", "Help"],
  "3.3.6": ["AAA", "Error Prevention (All)"],
  "3.3.7": ["A", "Redundant Entry"],
  "3.3.8": ["AA", "Accessible Authentication (Minimum)"],
  "3.3.9": ["AAA", "Accessible Authentication (Enhanced)"],
  "4.1.1": ["A", "Parsing (obsolete)"],
  "4.1.2": ["A", "Name, Role, Value"],
  "4.1.3": ["AA", "Status Messages"]
};
var SC_NAMES_I18N = {
  "1.1.1": { tr: "Metin D\u0131\u015F\u0131 \u0130\xE7erik", nl: "Niet-tekstuele Content" },
  "1.2.1": { tr: "Yaln\u0131zca Ses ve Yaln\u0131zca Video (Kay\u0131t)", nl: "Alleen Audio en Alleen Video (Vooraf opgenomen)" },
  "1.2.2": { tr: "Altyaz\u0131lar (\xD6nceden Kaydedilmi\u015F)", nl: "Ondertiteling (Vooraf opgenomen)" },
  "1.2.3": { tr: "Sesli Betimleme veya Medya Alternatifi", nl: "Audiodescriptie of Media-alternatief" },
  "1.2.4": { tr: "Altyaz\u0131lar (Canl\u0131 Yay\u0131n)", nl: "Ondertiteling (Live)" },
  "1.2.5": { tr: "Sesli Betimleme (\xD6nceden Kaydedilmi\u015F)", nl: "Audiodescriptie (Vooraf opgenomen)" },
  "1.2.6": { tr: "\u0130\u015Faret Dili (\xD6nceden Kaydedilmi\u015F)", nl: "Gebarentaal (Vooraf opgenomen)" },
  "1.2.7": { tr: "Geni\u015Fletilmi\u015F Sesli Betimleme", nl: "Uitgebreide Audiodescriptie" },
  "1.2.8": { tr: "Medya Alternatifi", nl: "Media-alternatief" },
  "1.2.9": { tr: "Yaln\u0131zca Ses (Canl\u0131)", nl: "Alleen Audio (Live)" },
  "1.3.1": { tr: "Bilgi ve \u0130li\u015Fkiler", nl: "Informatie en Relaties" },
  "1.3.2": { tr: "Anlaml\u0131 S\u0131ralama", nl: "Betekenisvolle Volgorde" },
  "1.3.3": { tr: "Duyusal \xD6zellikler", nl: "Zintuiglijke Eigenschappen" },
  "1.3.4": { tr: "Ekran Y\xF6n\xFC (Oryantasyon)", nl: "Weergavestand" },
  "1.3.5": { tr: "Girdi Amac\u0131n\u0131 Belirleme", nl: "Doel van Invoer Identificeren" },
  "1.3.6": { tr: "Amac\u0131 Belirleme", nl: "Doel Identificeren" },
  "1.4.1": { tr: "Renk Kullan\u0131m\u0131", nl: "Gebruik van Kleur" },
  "1.4.2": { tr: "Ses Kontrol\xFC", nl: "Geluidsbediening" },
  "1.4.3": { tr: "Kontrast (Minimum 4,5:1)", nl: "Contrast (Minimum)" },
  "1.4.4": { tr: "Metin Boyutland\u0131rma (%200)", nl: "Tekst Herschalen" },
  "1.4.5": { tr: "Metin G\xF6rselleri", nl: "Afbeeldingen van Tekst" },
  "1.4.6": { tr: "Kontrast (Geli\u015Fmi\u015F 7:1)", nl: "Contrast (Verbeterd)" },
  "1.4.7": { tr: "D\xFC\u015F\xFCk veya Arka Plan Sesi Yok", nl: "Weinig of Geen Achtergrondgeluid" },
  "1.4.8": { tr: "G\xF6rsel Sunum Esnekli\u011Fi", nl: "Visuele Presentatie" },
  "1.4.9": { tr: "Metin G\xF6rselleri (\u0130stisnas\u0131z)", nl: "Afbeeldingen van Tekst (Zonder Uitzondering)" },
  "1.4.10": { tr: "Yeniden Ak\u0131\u015F (Duyarl\u0131 / Reflow)", nl: "Herindeling (Reflow)" },
  "1.4.11": { tr: "Metin D\u0131\u015F\u0131 Kontrast (3:1 UI)", nl: "Niet-tekstueel Contrast" },
  "1.4.12": { tr: "Metin Bo\u015Fluklar\u0131", nl: "Tekstafstand" },
  "1.4.13": { tr: "Vurgu veya Odakta \u0130\xE7erik", nl: "Content bij Aanwijzen of Focus" },
  "2.1.1": { tr: "Klavye Eri\u015Fimi", nl: "Toetsenbord" },
  "2.1.2": { tr: "Klavye Tuza\u011F\u0131 Yok", nl: "Geen Toetsenbordval" },
  "2.1.3": { tr: "Klavye (\u0130stisnas\u0131z)", nl: "Toetsenbord (Zonder Uitzondering)" },
  "2.1.4": { tr: "Karakter Tu\u015F K\u0131sayollar\u0131", nl: "Enkele Tekentoetsen" },
  "2.2.1": { tr: "S\xFCre Ayarlanabilirli\u011Fi", nl: "Tijd Aanpasbaar" },
  "2.2.2": { tr: "Duraklat, Durdur, Gizle", nl: "Pauzeren, Stoppen, Verbergen" },
  "2.2.3": { tr: "Zaman S\u0131n\u0131r\u0131 Yok", nl: "Geen Tijdslimiet" },
  "2.2.4": { tr: "Kesintileri Erteleme", nl: "Onderbrekingen" },
  "2.2.5": { tr: "Yeniden Kimlik Do\u011Frulama", nl: "Opnieuw Authenticeren" },
  "2.2.6": { tr: "Zaman A\u015F\u0131m\u0131 Bildirimi", nl: "Time-outs" },
  "2.3.1": { tr: "\xDC\xE7 Parlama veya E\u015Fik Alt\u0131", nl: "Drie Flitsen of Onder Drempelwaarde" },
  "2.3.2": { tr: "\xDC\xE7 Parlama (Kesin S\u0131n\u0131r)", nl: "Drie Flitsen" },
  "2.3.3": { tr: "Etkile\u015Fim Animasyonlar\u0131n\u0131 Kapatma", nl: "Animatie uit Interacties" },
  "2.4.1": { tr: "Tekrarlanan Bloklar\u0131 Atlama", nl: "Blokken Omzeilen" },
  "2.4.2": { tr: "Ba\u015Fl\u0131kl\u0131 Sayfa", nl: "Paginatitel" },
  "2.4.3": { tr: "Mant\u0131ksal Odak S\u0131ras\u0131", nl: "Focusvolgorde" },
  "2.4.4": { tr: "Ba\u011Flant\u0131 Amac\u0131 (Ba\u011Flamda)", nl: "Linkdoel (In Context)" },
  "2.4.5": { tr: "Birden Fazla Eri\u015Fim Yolu", nl: "Meerdere Manieren" },
  "2.4.6": { tr: "Ba\u015Fl\u0131klar ve Etiketler", nl: "Koppen en Labels" },
  "2.4.7": { tr: "G\xF6r\xFCn\xFCr Odak G\xF6stergesi", nl: "Focus Zichtbaar" },
  "2.4.8": { tr: "Konum Bilgisi (Breadcrumb)", nl: "Locatie" },
  "2.4.9": { tr: "Ba\u011Flant\u0131 Amac\u0131 (Yaln\u0131zca Ba\u011Flant\u0131)", nl: "Linkdoel (Alleen Link)" },
  "2.4.10": { tr: "B\xF6l\xFCm Ba\u015Fl\u0131klar\u0131", nl: "Sectiekoppen" },
  "2.4.11": { tr: "Odak Kapat\u0131lmam\u0131\u015F (Minimum)", nl: "Focus Niet Bedekt (Minimum)" },
  "2.4.12": { tr: "Odak Kapat\u0131lmam\u0131\u015F (Geli\u015Fmi\u015F)", nl: "Focus Niet Bedekt (Verbeterd)" },
  "2.4.13": { tr: "Odak G\xF6r\xFCn\xFCm\xFC ve Kontrast\u0131", nl: "Focusweergave" },
  "2.5.1": { tr: "\u0130\u015Faret\xE7i Hareketleri", nl: "Aanwijzergebaren" },
  "2.5.2": { tr: "\u0130\u015Faret\xE7i \u0130ptali", nl: "Aanwijzerannulering" },
  "2.5.3": { tr: "Eri\u015Filebilir \u0130simde Etiket", nl: "Label in Naam" },
  "2.5.4": { tr: "Cihaz Hareketiyle Etkinle\u015Ftirme", nl: "Bewegingsactivering" },
  "2.5.5": { tr: "Hedef Boyutu (Geli\u015Fmi\u015F 44x44px)", nl: "Doelgrootte (Verbeterd)" },
  "2.5.6": { tr: "E\u015Fzamanl\u0131 Girdi Mekanizmalar\u0131", nl: "Gelijktijdige Invoermechanismen" },
  "2.5.7": { tr: "S\xFCr\xFCkleme Hareketleri Alternatifi", nl: "Sleepbewegingen" },
  "2.5.8": { tr: "Hedef Boyutu (Minimum 24x24px)", nl: "Doelgrootte (Minimum)" },
  "3.1.1": { tr: "Sayfa Dili Tan\u0131m\u0131", nl: "Taal van de Pagina" },
  "3.1.2": { tr: "B\xF6l\xFCmlerin Dili", nl: "Taal van Onderdelen" },
  "3.1.3": { tr: "Al\u0131\u015F\u0131lmad\u0131k Kelimeler", nl: "Ongebruikelijke Woorden" },
  "3.1.4": { tr: "K\u0131saltmalar\u0131n A\xE7\u0131klanmas\u0131", nl: "Afkortingen" },
  "3.1.5": { tr: "Okuma Seviyesi Kolayl\u0131\u011F\u0131", nl: "Leesniveau" },
  "3.1.6": { tr: "Telaffuz Bilgisi", nl: "Uitspraak" },
  "3.2.1": { tr: "Odakland\u0131\u011F\u0131nda Beklenmedik De\u011Fi\u015Fiklik Yok", nl: "Bij Focus" },
  "3.2.2": { tr: "Girdi Yap\u0131ld\u0131\u011F\u0131nda Beklenmedik De\u011Fi\u015Fiklik Yok", nl: "Bij Invoer" },
  "3.2.3": { tr: "Tutarl\u0131 Gezinme Yap\u0131s\u0131", nl: "Consistente Navigatie" },
  "3.2.4": { tr: "Tutarl\u0131 Bile\u015Fen Tan\u0131mlama", nl: "Consistente Identificatie" },
  "3.2.5": { tr: "Yaln\u0131zca \u0130stek \xDCzerine De\u011Fi\u015Fiklik", nl: "Wijziging op Verzoek" },
  "3.2.6": { tr: "Tutarl\u0131 Yard\u0131m Mekanizmas\u0131", nl: "Consistente Hulp" },
  "3.3.1": { tr: "Hata Tan\u0131mlama ve Bildirimi", nl: "Foutidentificatie" },
  "3.3.2": { tr: "Form Etiketleri ve Talimatlar", nl: "Labels of Instructies" },
  "3.3.3": { tr: "Hata D\xFCzeltme \xD6nerisi", nl: "Foutsuggestie" },
  "3.3.4": { tr: "Hata \xD6nleme (Yasal, Finansal, Sa\u011Fl\u0131k Verisi)", nl: "Foutpreventie (Juridisch, Financieel, Gegevens)" },
  "3.3.5": { tr: "Ba\u011Flamsal Yard\u0131m", nl: "Contextuele Hulp" },
  "3.3.6": { tr: "Hata \xD6nleme (T\xFCm Formlar)", nl: "Foutpreventie (Alle)" },
  "3.3.7": { tr: "Gereksiz Yinelenen Veri Giri\u015Fi \xD6nleme", nl: "Overbodige Invoer Voorkomen" },
  "3.3.8": { tr: "Eri\u015Filebilir Kimlik Do\u011Frulama (Bili\u015Fsel Test Yok)", nl: "Toegankelijke Authenticatie (Minimum)" },
  "3.3.9": { tr: "Eri\u015Filebilir Kimlik Do\u011Frulama (Geli\u015Fmi\u015F)", nl: "Toegankelijke Authenticatie (Verbeterd)" },
  "4.1.1": { tr: "HTML Ayr\u0131\u015Ft\u0131rma (Eski / WCAG 2.2)", nl: "HTML Parsen (Verouderd/WCAG 2.2)" },
  "4.1.2": { tr: "\u0130sim, Rol, De\u011Fer (ARIA Semanti\u011Fi)", nl: "Naam, Rol, Waarde" },
  "4.1.3": { tr: "Dinamik Durum Mesajlar\u0131 (aria-live)", nl: "Statusberichten (aria-live)" }
};
function scTitleEn(sc) {
  return SC_TABLE[sc]?.[1] ?? "";
}
function scTitleIn(sc, lang) {
  const en2 = scTitleEn(sc);
  if (!en2) return "";
  const primary = lang.toLowerCase().split(/[-_]/)[0];
  const loc = SC_NAMES_I18N[sc];
  if (loc && (primary === "tr" || primary === "nl")) return loc[primary] || en2;
  return en2;
}
function scLevel(sc, fallback = "") {
  return SC_TABLE[sc]?.[0] ?? fallback;
}
function compareSc(a, b) {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d;
  }
  return 0;
}
function understandingUrl(sc) {
  const title = scTitleEn(sc).toLowerCase().replace(/\(|\)|,/g, "").replace(/\s+/g, "-");
  return title ? `https://www.w3.org/WAI/WCAG22/Understanding/${title}.html` : "https://www.w3.org/WAI/WCAG22/Understanding/";
}

// ../mcp-server/src/vendor/report-kit/model.ts
var REPORT_SCHEMA = "accessfy.report";
var REPORT_SCHEMA_VERSION = 1;
var SEVERITIES2 = ["critical", "serious", "moderate", "minor"];
var PRINCIPLES = ["P", "O", "U", "R"];
var EXPORT_MODES = ["none", "summary", "full"];
function unifyErrors(c) {
  if (typeof c.violations === "number") c.errors = c.violations;
  return c;
}
function isLocked(f) {
  return f.locked === true;
}
function issueKind(f) {
  if (isLocked(f)) return f.kind === "review" ? "review" : f.kind === "suggestion" ? "practice" : f.kind === "third" ? "third" : "error";
  if (f.thirdParty) return "third";
  if (f.bestPractice) return "practice";
  if (f.confidence === "manual") return "review";
  return "error";
}
function severityOf(raw) {
  return SEVERITIES2.includes(raw) ? raw : null;
}
function principleOf(criterion) {
  const m = /^([1-4])\.\d+\.\d+$/.exec(String(criterion ?? "").trim());
  return m ? PRINCIPLES[Number(m[1]) - 1] ?? null : null;
}
var SEV_RANK = { critical: 0, serious: 1, moderate: 2, minor: 3 };
function severityRank2(s) {
  const v = severityOf(s);
  return v === null ? 9 : SEV_RANK[v];
}
function zeroSeverity() {
  return { critical: 0, serious: 0, moderate: 0, minor: 0 };
}
function countFindings(findings) {
  const c = { errors: 0, review: 0, thirdParty: 0, practice: 0, failedCriteria: 0, bySeverity: zeroSeverity() };
  const failed = /* @__PURE__ */ new Set();
  for (const f of findings) {
    const k = issueKind(f);
    if (k === "error") {
      c.errors++;
      if (f.criterion) failed.add(f.criterion);
      const s = severityOf(f.severity);
      if (s) c.bySeverity[s]++;
    } else if (k === "review") c.review++;
    else if (k === "third") c.thirdParty++;
    else c.practice++;
  }
  c.failedCriteria = failed.size;
  return c;
}
function criterionGroups(findings, kinds) {
  const groups = /* @__PURE__ */ new Map();
  for (const f of findings) {
    if (!kinds.includes(issueKind(f))) continue;
    const principle = principleOf(f.criterion);
    if (!principle || !f.criterion) continue;
    const key = f.criterion.trim();
    const sev = severityOf(f.severity);
    let g = groups.get(key);
    if (!g) {
      g = { criterion: key, principle, severity: sev, count: 0, locked: 0, items: [] };
      groups.set(key, g);
    }
    g.count++;
    if (isLocked(f)) g.locked++;
    else g.items.push(f);
    if (severityRank2(sev) < severityRank2(g.severity)) g.severity = sev;
  }
  return [...groups.values()].sort((a, b) => severityRank2(a.severity) - severityRank2(b.severity) || b.count - a.count || compareSc(a.criterion, b.criterion));
}
function lockSummary(findings) {
  let total = 0;
  let detailed = 0;
  let locked = 0;
  let unknownSeverity = 0;
  const bySeverity2 = zeroSeverity();
  for (const f of findings) {
    const k = issueKind(f);
    if (k === "third" || k === "practice") {
      if (isLocked(f)) {
        locked++;
        const s = severityOf(f.severity);
        if (s) bySeverity2[s]++;
        else unknownSeverity++;
      }
      continue;
    }
    total++;
    if (isLocked(f)) {
      locked++;
      const s = severityOf(f.severity);
      if (s) bySeverity2[s]++;
      else unknownSeverity++;
    } else detailed++;
  }
  return locked > 0 ? { total, detailed, locked, bySeverity: bySeverity2, unknownSeverity } : null;
}
function failingHtml(f) {
  return f.element?.outerHtml ?? f.htmlSnippet ?? "";
}
function fixCode(f) {
  return f.fix?.code || f.fix_code || "";
}
function usesViolations(m) {
  return typeof m.counts.violations === "number";
}
function headlineCount(m) {
  return usesViolations(m) ? m.counts.violations : m.counts.errors;
}
function headlineKinds(m) {
  return usesViolations(m) ? ["error", "review"] : ["error"];
}
function scoreBand(score2) {
  const shown = Math.round(score2 * 10) / 10;
  return shown >= 90 ? "high" : shown >= 70 ? "mid" : "low";
}
function hostOf(url) {
  const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#:]+)/i.exec(url.trim());
  return m ? m[1].toLowerCase() : url.trim();
}
function scoreDelta(m) {
  const prev = [...m.history ?? []].reverse().find((h) => typeof h.score === "number");
  if (!prev || typeof m.score !== "number" || typeof prev.score !== "number") return null;
  const diff = Math.round((m.score - prev.score) * 10) / 10;
  return { prevAt: prev.finishedAt, prev: prev.score, diff, dir: diff > 0 ? "up" : diff < 0 ? "down" : "flat" };
}
function errorTrend(m, max = 10) {
  const all = [...(m.history ?? []).map((h) => ({ at: h.finishedAt, errors: h.errors })), { at: m.finishedAt, errors: headlineCount(m) }];
  const out = all.slice(-max);
  return out.length >= 2 ? out : [];
}

// ../mcp-server/src/vendor/report-kit/messages.ts
var EXT_MESSAGES = {
  tr: {
    report_h1: "Eri\u015Filebilirlik raporu",
    report_eyebrow: "Eri\u015Filebilirlik tarama \xF6zeti",
    report_doc_title_host: "Eri\u015Filebilirlik Raporu: {host} \xB7 accessfy.ai",
    report_h1_site_one: "{host} \xB7 {n} sayfa",
    report_h1_site_other: "{host} \xB7 {n} sayfa",
    report_skip: "Rapora ge\xE7",
    report_score_of: "100 \xFCzerinden",
    report_score_none: "Puan yok",
    report_score_aria: "Puan 100 \xFCzerinden {score}",
    report_band_low: "D\xFC\u015F\xFCk bant (70 alt\u0131)",
    report_band_mid: "Orta bant",
    report_band_high: "Y\xFCksek bant",
    stat_score: "Puan",
    stat_pages: "Sayfa",
    stat_errors: "Hata",
    stat_violations: "\u0130hlal",
    stat_failed_criteria: "Kar\u015F\u0131lanmayan \xF6l\xE7\xFCt",
    stat_review: "\u0130nceleme gerekli",
    stat_review_of_violations: "\u0130ncelenecek ihlal",
    stat_suggestions: "\u0130yile\u015Ftirme \xF6nerileri",
    stat_risk: "Risk d\xFCzeyi",
    risk_high: "Y\xFCksek",
    risk_medium: "Orta",
    risk_low: "D\xFC\u015F\xFCk",
    sev_critical: "Kritik",
    sev_serious: "Ciddi",
    sev_moderate: "Orta",
    sev_minor: "D\xFC\u015F\xFCk",
    kind_error: "Hata",
    kind_review: "\u0130nceleme gerekli",
    kind_third: "\xDC\xE7\xFCnc\xFC taraf i\xE7erik",
    kind_practice: "\xD6nerilen uygulama",
    report_principles_title: "D\xF6rt ilke",
    report_principles_intro: "WCAG \xF6l\xE7\xFCtleri d\xF6rt ilkeye ayr\u0131l\u0131r. \xC7emberde Alg\u0131lanabilir sol \xFCstte ba\u015Flar, ilkeler saat y\xF6n\xFCnde s\u0131ralan\u0131r; kartlar okuma s\u0131ras\u0131yla dizilir.",
    report_pr_p: "Alg\u0131lanabilir",
    report_pr_o: "Kullan\u0131labilir",
    report_pr_u: "Anla\u015F\u0131labilir",
    report_pr_r: "Sa\u011Flam",
    report_pr_p_q: "\u0130\xE7erik g\xF6r\xFClebilir ve duyulabilir mi?",
    report_pr_o_q: "Her \u015Fey klavyeyle ve dokunarak \xE7al\u0131\u015Ft\u0131r\u0131labiliyor mu?",
    report_pr_u_q: "Metinler ve formlar a\xE7\u0131k m\u0131?",
    report_pr_r_q: "Yard\u0131mc\u0131 teknoloji \xF6\u011Feleri do\u011Fru okuyor mu?",
    report_pr_failed: "Ba\u015Far\u0131s\u0131z \xF6l\xE7\xFCt",
    report_pr_review: "\u0130ncelenecek \xF6l\xE7\xFCt",
    report_pr_elements: "sorunlu \xF6\u011Fe",
    report_pr_none: "Bu ilkede sorun bulunmad\u0131.",
    report_pr_score_of: "/ 100",
    report_col_principle: "\u0130lke",
    report_col_total: "Toplam",
    report_std_title: "Standart e\u015Fleme",
    report_std_none: "Veri yok: motor bu taramada standart e\u015Flemesi g\xF6ndermedi. EN 301 549 (EAA), Section 508 ve ADA kar\u015F\u0131l\u0131klar\u0131 g\xF6sterilemiyor.",
    report_std_engine_summary: "Her standard\u0131n otomatik denetlenen \xF6l\xE7\xFCtlerinde ge\xE7en \xF6l\xE7\xFCtlerin pay\u0131. Bu bir uyum beyan\u0131 de\u011Fildir; elle denetim gerektiren \xF6l\xE7\xFCtler say\u0131lmaz.",
    report_col_standard: "Standart",
    report_col_basis: "Dayanak",
    report_col_applicable: "Denetlenen \xF6l\xE7\xFCt",
    report_col_pct: "Y\xFCzde",
    report_status_pass: "Ge\xE7ti",
    report_status_fail: "Ba\u015Far\u0131s\u0131z",
    report_status_rev: "\u0130ncelenecek",
    report_status_na: "Uygulanmad\u0131",
    report_std_pct_none: "y\xFCzde yok",
    report_sev_title: "\xD6nem da\u011F\u0131l\u0131m\u0131",
    report_sev_total: "T\xFCm ihlaller",
    report_issues_title: "Ba\u015Far\u0131 \xF6l\xE7\xFCt\xFCne g\xF6re sorunlar",
    report_issues_intro: "Her \xF6l\xE7\xFCt alt\u0131nda hatal\u0131 \xF6\u011Feler; g\xF6r\xFCnt\xFC, hatal\u0131 kod, d\xFCzeltme \xF6nerisi ve g\xF6r\xFCld\xFC\u011F\xFC sayfalarla listelenir.",
    report_no_errors: "Taranan sayfalarda hata bulunmad\u0131.",
    report_elements_one: "{n} \xF6\u011Fe",
    report_elements_other: "{n} \xF6\u011Fe",
    report_code_failing: "Hatal\u0131 kod",
    report_shot_alt: "Hatal\u0131 \xF6\u011Fenin ekran g\xF6r\xFCnt\xFCs\xFC: {selector}",
    sp_trend: "Zaman i\xE7inde hatalar",
    sp_trend_aria: "Son {n} taramadaki hatalar, eskiden yeniye: {list}",
    sp_delta_vs: "{date} taramas\u0131na g\xF6re",
    sp_delta_up: "puan artt\u0131",
    sp_delta_down: "puan d\xFC\u015Ft\xFC",
    sp_delta_flat: "puan de\u011Fi\u015Fmedi",
    report_col_elements: "\xD6\u011Fe",
    report_code_fix: "\xD6nerilen d\xFCzeltme",
    report_code_css: "Eklenecek CSS",
    report_how_to_fix: "Nas\u0131l d\xFCzeltilir",
    report_wcag_link: "\xD6l\xE7\xFCt\xFC anlamak",
    report_review_title: "\u0130nceleme gerekli",
    report_review_intro: "Bunlara makine karar veremez. Her birini bir ki\u015Fi denetlemelidir.",
    report_third_title: "\xDC\xE7\xFCnc\xFC taraf i\xE7erik",
    report_third_intro: "Ba\u015Fka sa\u011Flay\u0131c\u0131lardan g\xF6m\xFCl\xFC i\xE7erikteki (sohbet, harita, video) hatalar. Toplamlara kat\u0131lmaz; d\xFCzeltmesini sa\u011Flay\u0131c\u0131dan isteyin.",
    report_practice_title: "\xD6nerilen uygulamalar",
    report_practice_intro: "WCAG ihlali de\u011Fil, ama siteyi yard\u0131mc\u0131 teknolojiyle kullanmay\u0131 kolayla\u015Ft\u0131r\u0131r.",
    report_pages_title: "Taranan sayfalar",
    report_skipped_one: "Atlanan sayfa ({n})",
    report_skipped_other: "Atlanan sayfalar ({n})",
    lock_locked: "Ayr\u0131nt\u0131 kilitli",
    lock_counter: "{open} / {total} bulgunun ayr\u0131nt\u0131s\u0131 a\xE7\u0131k",
    lock_count_one: "{n} kilitli",
    lock_count_other: "{n} kilitli",
    lock_cta_details: "T\xFCm bulgular\u0131n ayr\u0131nt\u0131s\u0131 i\xE7in paketinizi y\xFCkseltin",
    lock_cta_upgrade: "Paketleri g\xF6r",
    lock_reason_limit: "Hesaps\u0131z en \xF6nemli 5 bulgunun ayr\u0131nt\u0131s\u0131 g\xF6r\xFCn\xFCr; \xFCcretsiz hesapta t\xFCm bulgular",
    lock_reason_limit_paid: "T\xFCm bulgular\u0131n ayr\u0131nt\u0131s\u0131 \xFCcretli paketlerde",
    lock_reason_aaa: "AAA ayr\u0131nt\u0131s\u0131 Pro'da",
    lock_reason_summary: "T\xFCm sitenin ayr\u0131nt\u0131s\u0131 \xFCcretli paketlerde",
    export_summary_title: "\xD6zet rapor",
    export_summary_note: "\xD6zet d\u0131\u015Fa aktarma: puan, say\u0131lar ve ilk 5 bulgunun ba\u015Fl\u0131\u011F\u0131. T\xFCm bulgular i\xE7in paketinizi y\xFCkseltin.",
    export_summary_tag: "\xF6zet",
    x_top_findings: "\u0130lk 5 bulgu",
    export_signup: "\xDCcretsiz hesapla \xF6zet PDF/Excel",
    x_sheet_summary: "\xD6zet",
    x_sheet_issues: "Sorunlar",
    x_sheet_pages: "Sayfalar",
    x_sheet_skipped: "Atlananlar",
    x_field: "Alan",
    x_value: "De\u011Fer",
    x_site: "Web sitesi",
    x_start_url: "Ba\u015Flang\u0131\xE7 sayfas\u0131",
    x_date: "Tarih",
    x_duration: "S\xFCre",
    x_standard: "Standart",
    x_device: "Cihaz",
    x_status: "Durum",
    x_engine: "Motor",
    x_page: "Sayfa",
    x_pass: "Ge\xE7i\u015F",
    x_criterion: "\xD6l\xE7\xFCt",
    x_criterion_title: "\xD6l\xE7\xFCt ad\u0131",
    x_level: "D\xFCzey",
    x_severity: "\xD6nem",
    x_type: "T\xFCr",
    x_rule: "Kural",
    x_message: "\u0130leti",
    x_selector: "Se\xE7ici",
    x_html: "Hatal\u0131 kod",
    x_remediation: "Nas\u0131l d\xFCzeltilir",
    x_fix: "\xD6nerilen d\xFCzeltme",
    x_link: "WCAG ba\u011Flant\u0131s\u0131",
    x_reason: "Neden",
    x_http: "HTTP durumu",
    fact_third_party: "\xDC\xE7\xFCnc\xFC taraf hatalar\u0131 (ayr\u0131 say\u0131l\u0131r)",
    fact_overlay: "Eri\u015Filebilirlik katman\u0131",
    fact_overlay_none: "Bulunmad\u0131",
    fact_session: "Oturum",
    fact_session_clean: "\u0130lk kez gelen ziyaret\xE7i gibi (\xE7erezsiz)",
    tag_stopped: "Durduruldu",
    tag_failed: "Ba\u015Far\u0131s\u0131z",
    tag_complete: "Tamamland\u0131",
    report_engine: "Accessfy Auditor v{v}",
    report_engine_name: "Accessfy Auditor",
    report_note_disclaimer: "Otomatik denetim yaln\u0131z makinenin \xF6l\xE7ebildi\u011Fini bulur. S\u0131f\u0131r hata, sitenin WCAG'ye uydu\u011Fu anlam\u0131na gelmez; klavye, ekran okuyucu ve i\xE7erik incelemesi yine insan ister.",
    report_calm_note: "Otomatik tarama tam uyum kan\u0131t\u0131 de\u011Fildir. Klavye, ekran okuyucu ve i\xE7erik denetimi yine bir ki\u015Fi ister. \u0130ncelenecek maddeler puana kat\u0131lmaz.",
    report_facts_title: "Bu tarama",
    report_fact_engine: "Motor",
    std_a: "WCAG 2.2 \xB7 A d\xFCzeyi",
    std_aa: "WCAG 2.2 \xB7 AA d\xFCzeyi",
    std_aaa: "WCAG 2.2 \xB7 AAA d\xFCzeyi",
    std_508: "Section 508",
    std_eaa: "EAA (EN 301 549)",
    std_ada: "ADA",
    std_scan_gate: "WCAG 2.2 AAA d\xFCzeyinde tarand\u0131 \xB7 kap\u0131 d\xFCzeyi {gate}",
    device_desktop: "Masa\xFCst\xFC",
    device_mobile: "Mobil",
    device_both: "Masa\xFCst\xFC ve mobil",
    pass_base: "Katmans\u0131z",
    pass_overlay: "Sitenin katman\u0131yla",
    pass_afy: "accessfy.ai ile",
    skip_robots: "robots.txt engelliyor",
    skip_excluded: "Atlanan bir s\xF6zc\xFCk ya da yolla e\u015Fle\u015Fiyor",
    skip_error: "Sayfa hata d\xF6nd\xFCrd\xFC",
    skip_timeout: "Sayfa \xE7ok ge\xE7 y\xFCklendi",
    skip_login: "Giri\u015F gerektiriyor",
    skip_limit: "Sayfa s\u0131n\u0131r\u0131na ula\u015F\u0131ld\u0131",
    skip_not_html: "Web sayfas\u0131 de\u011Fil (dosya ya da indirme)",
    skip_action: "Ba\u011Flant\u0131 bir i\u015Flem yap\u0131yor (\xF6r. oturumu kapatma)",
    skip_other: "Atland\u0131",
    summary_page_tag: "\xD6zet",
    report_pct: "%{n}",
    report_level_aria: "{level} d\xFCzeyi",
    report_data_table: "Veri tablosu",
    fix_template_label: "\xDCcretsiz \u015Fablon d\xFCzeltme",
    sp_top_findings_one: "En \xF6nemli {n} bulgu",
    sp_top_findings_other: "En \xF6nemli {n} bulgu"
  },
  en: {
    report_h1: "Accessibility report",
    report_eyebrow: "Accessibility scan summary",
    report_doc_title_host: "Accessibility Report: {host} \xB7 accessfy.ai",
    report_h1_site_one: "{host} \xB7 {n} page",
    report_h1_site_other: "{host} \xB7 {n} pages",
    report_skip: "Skip to report",
    report_score_of: "out of 100",
    report_score_none: "No score",
    report_score_aria: "Score {score} out of 100",
    report_band_low: "Low band (below 70)",
    report_band_mid: "Middle band",
    report_band_high: "High band",
    stat_score: "Score",
    stat_pages: "Pages",
    stat_errors: "Errors",
    stat_violations: "Violations",
    stat_failed_criteria: "Failed criteria",
    stat_review: "Needs review",
    stat_review_of_violations: "Violations to review",
    stat_suggestions: "Improvement suggestions",
    stat_risk: "Risk level",
    risk_high: "High",
    risk_medium: "Medium",
    risk_low: "Low",
    sev_critical: "Critical",
    sev_serious: "Serious",
    sev_moderate: "Moderate",
    sev_minor: "Minor",
    kind_error: "Error",
    kind_review: "Needs review",
    kind_third: "Third-party content",
    kind_practice: "Recommended practice",
    report_principles_title: "Four principles",
    report_principles_intro: "WCAG criteria fall under four principles. On the ring, Perceivable starts at the top left and the principles follow clockwise; the cards are in reading order.",
    report_pr_p: "Perceivable",
    report_pr_o: "Operable",
    report_pr_u: "Understandable",
    report_pr_r: "Robust",
    report_pr_p_q: "Can the content be seen and heard?",
    report_pr_o_q: "Can everything be used by keyboard and touch?",
    report_pr_u_q: "Are texts and forms clear?",
    report_pr_r_q: "Does assistive technology read the elements correctly?",
    report_pr_failed: "Failed criteria",
    report_pr_review: "Criteria to review",
    report_pr_elements: "elements with issues",
    report_pr_none: "No issues found under this principle.",
    report_pr_score_of: "/ 100",
    report_col_principle: "Principle",
    report_col_total: "Total",
    report_std_title: "Standards mapping",
    report_std_none: "No data: the engine sent no standards mapping for this scan. EN 301 549 (EAA), Section 508 and ADA equivalents cannot be shown.",
    report_std_engine_summary: "Share of passed criteria among each standard's automatically checked criteria. This is not a conformance statement; criteria that need manual checks are not counted.",
    report_col_standard: "Standard",
    report_col_basis: "Basis",
    report_col_applicable: "Checked criteria",
    report_col_pct: "Percentage",
    report_status_pass: "Passed",
    report_status_fail: "Failed",
    report_status_rev: "To review",
    report_status_na: "Not applicable",
    report_std_pct_none: "no percentage",
    report_sev_title: "Severity breakdown",
    report_sev_total: "All violations",
    report_issues_title: "Issues by success criterion",
    report_issues_intro: "Each criterion lists the failing elements with a picture, the failing code, how to fix it and the pages where it was seen.",
    report_no_errors: "No errors found on the scanned pages.",
    report_elements_one: "{n} element",
    report_elements_other: "{n} elements",
    report_code_failing: "Failing code",
    report_shot_alt: "Screenshot of the failing element {selector}",
    sp_trend: "Errors over time",
    sp_trend_aria: "Errors in the last {n} scans, oldest first: {list}",
    sp_delta_vs: "compared with the {date} scan",
    sp_delta_up: "score went up",
    sp_delta_down: "score went down",
    sp_delta_flat: "score unchanged",
    report_col_elements: "Elements",
    report_code_fix: "Suggested fix",
    report_code_css: "CSS to add",
    report_how_to_fix: "How to fix",
    report_wcag_link: "Understanding the criterion",
    report_review_title: "Needs review",
    report_review_intro: "A machine cannot decide these. A person should check each one.",
    report_third_title: "Third-party content",
    report_third_intro: "Errors inside embedded content from other providers (chat, maps, video). They are not counted in the totals; ask the provider to fix them.",
    report_practice_title: "Recommended practices",
    report_practice_intro: "Not WCAG failures, but they make the site easier to use with assistive technology.",
    report_pages_title: "Scanned pages",
    report_skipped_one: "Skipped page ({n})",
    report_skipped_other: "Skipped pages ({n})",
    lock_locked: "Details locked",
    lock_counter: "{open} / {total} findings show details",
    lock_count_one: "{n} locked",
    lock_count_other: "{n} locked",
    lock_cta_details: "Upgrade your plan to see details for every finding",
    lock_cta_upgrade: "See plans",
    lock_reason_limit: "Without an account you see details for the 5 most important findings; a free account shows every finding",
    lock_reason_limit_paid: "Details for every finding are in paid plans",
    lock_reason_aaa: "AAA details are in Pro",
    lock_reason_summary: "Details for the whole site are in paid plans",
    export_summary_title: "Summary report",
    export_summary_note: "Summary export: score, counts and the titles of the first 5 findings. Upgrade your plan for every finding.",
    export_summary_tag: "summary",
    x_top_findings: "First 5 findings",
    export_signup: "Summary PDF/Excel with a free account",
    x_sheet_summary: "Summary",
    x_sheet_issues: "Issues",
    x_sheet_pages: "Pages",
    x_sheet_skipped: "Skipped",
    x_field: "Field",
    x_value: "Value",
    x_site: "Website",
    x_start_url: "Start page",
    x_date: "Date",
    x_duration: "Duration",
    x_standard: "Standard",
    x_device: "Device",
    x_status: "Status",
    x_engine: "Engine",
    x_page: "Page",
    x_pass: "Pass",
    x_criterion: "Criterion",
    x_criterion_title: "Criterion name",
    x_level: "Level",
    x_severity: "Severity",
    x_type: "Type",
    x_rule: "Rule",
    x_message: "Message",
    x_selector: "Selector",
    x_html: "Failing code",
    x_remediation: "How to fix",
    x_fix: "Suggested fix",
    x_link: "WCAG link",
    x_reason: "Reason",
    x_http: "HTTP status",
    fact_third_party: "Third-party errors (counted separately)",
    fact_overlay: "Accessibility widget",
    fact_overlay_none: "None detected",
    fact_session: "Session",
    fact_session_clean: "As a first-time visitor (no cookies)",
    tag_stopped: "Stopped",
    tag_failed: "Failed",
    tag_complete: "Complete",
    report_engine: "Accessfy Auditor v{v}",
    report_engine_name: "Accessfy Auditor",
    report_note_disclaimer: "Automated checks find only what can be measured by a machine. Zero errors does not mean the site conforms to WCAG; keyboard, screen reader and content review still need a person.",
    report_calm_note: "An automated scan is not proof of full conformance. Keyboard, screen reader and content checks still need a person. Items to review are not counted in the score.",
    report_facts_title: "This scan",
    report_fact_engine: "Engine",
    std_a: "WCAG 2.2 \xB7 Level A",
    std_aa: "WCAG 2.2 \xB7 Level AA",
    std_aaa: "WCAG 2.2 \xB7 Level AAA",
    std_508: "Section 508",
    std_eaa: "EAA (EN 301 549)",
    std_ada: "ADA",
    std_scan_gate: "Scanned at WCAG 2.2 AAA \xB7 gate level {gate}",
    device_desktop: "Desktop",
    device_mobile: "Mobile",
    device_both: "Desktop and mobile",
    pass_base: "Without widget",
    pass_overlay: "With the site widget",
    pass_afy: "With accessfy.ai",
    skip_robots: "Blocked by robots.txt",
    skip_excluded: "Matches a skipped word or path",
    skip_error: "Page returned an error",
    skip_timeout: "Page took too long to load",
    skip_login: "Requires signing in",
    skip_limit: "Page limit reached",
    skip_not_html: "Not a web page (file or download)",
    skip_action: "Link performs an action (for example sign out)",
    skip_other: "Skipped",
    summary_page_tag: "Summary",
    report_pct: "{n}%",
    report_level_aria: "Level {level}",
    report_data_table: "Data table",
    fix_template_label: "Free template fix",
    sp_top_findings_one: "Top finding",
    sp_top_findings_other: "Top {n} findings"
  },
  nl: {
    report_h1: "Toegankelijkheidsrapport",
    report_eyebrow: "Samenvatting toegankelijkheidsscan",
    report_doc_title_host: "Toegankelijkheidsrapport: {host} \xB7 accessfy.ai",
    report_h1_site_one: "{host} \xB7 {n} pagina",
    report_h1_site_other: "{host} \xB7 {n} pagina's",
    report_skip: "Naar het rapport",
    report_score_of: "van de 100",
    report_score_none: "Geen score",
    report_score_aria: "Score {score} van 100",
    report_band_low: "Lage band (onder 70)",
    report_band_mid: "Middenband",
    report_band_high: "Hoge band",
    stat_score: "Score",
    stat_pages: "Pagina's",
    stat_errors: "Fouten",
    stat_violations: "Overtredingen",
    stat_failed_criteria: "Niet gehaalde criteria",
    stat_review: "Controle nodig",
    stat_review_of_violations: "Waarvan te controleren",
    stat_suggestions: "Verbeteraanbevelingen",
    stat_risk: "Risiconiveau",
    risk_high: "Hoog",
    risk_medium: "Gemiddeld",
    risk_low: "Laag",
    sev_critical: "Kritiek",
    sev_serious: "Ernstig",
    sev_moderate: "Matig",
    sev_minor: "Gering",
    kind_error: "Fout",
    kind_review: "Controle nodig",
    kind_third: "Inhoud van derden",
    kind_practice: "Aanbevolen praktijk",
    report_principles_title: "Vier principes",
    report_principles_intro: "WCAG-criteria vallen onder vier principes. Op de ring begint Waarneembaar linksboven en volgen de principes met de klok mee; de kaarten staan in leesvolgorde.",
    report_pr_p: "Waarneembaar",
    report_pr_o: "Bedienbaar",
    report_pr_u: "Begrijpelijk",
    report_pr_r: "Robuust",
    report_pr_p_q: "Is de inhoud te zien en te horen?",
    report_pr_o_q: "Is alles met toetsenbord en aanraking te bedienen?",
    report_pr_u_q: "Zijn teksten en formulieren duidelijk?",
    report_pr_r_q: "Leest hulptechnologie de elementen goed?",
    report_pr_failed: "Niet gehaalde criteria",
    report_pr_review: "Te beoordelen criteria",
    report_pr_elements: "elementen met problemen",
    report_pr_none: "Geen problemen gevonden onder dit principe.",
    report_pr_score_of: "/ 100",
    report_col_principle: "Principe",
    report_col_total: "Totaal",
    report_std_title: "Koppeling met standaarden",
    report_std_none: "Geen gegevens: de engine stuurde voor deze scan geen koppeling met standaarden. EN 301 549 (EAA), Section 508 en ADA kunnen niet worden getoond.",
    report_std_engine_summary: "Aandeel gehaalde criteria binnen de automatisch gecontroleerde criteria van elke standaard. Dit is geen conformiteitsverklaring; criteria die handmatige controle vragen tellen niet mee.",
    report_col_standard: "Standaard",
    report_col_basis: "Basis",
    report_col_applicable: "Gecontroleerde criteria",
    report_col_pct: "Percentage",
    report_status_pass: "Gehaald",
    report_status_fail: "Niet gehaald",
    report_status_rev: "Te beoordelen",
    report_status_na: "Niet van toepassing",
    report_std_pct_none: "geen percentage",
    report_sev_title: "Verdeling naar ernst",
    report_sev_total: "Alle overtredingen",
    report_issues_title: "Problemen per succescriterium",
    report_issues_intro: "Per criterium staan de foute elementen met afbeelding, foute code, hoe u het oplost en de pagina's waar het voorkomt.",
    report_no_errors: "Geen fouten gevonden op de gescande pagina's.",
    report_elements_one: "{n} element",
    report_elements_other: "{n} elementen",
    report_code_failing: "Foute code",
    report_shot_alt: "Schermafbeelding van het foute element {selector}",
    sp_trend: "Fouten in de tijd",
    sp_trend_aria: "Fouten in de laatste {n} scans, oudste eerst: {list}",
    sp_delta_vs: "ten opzichte van de scan van {date}",
    sp_delta_up: "score gestegen",
    sp_delta_down: "score gedaald",
    sp_delta_flat: "score ongewijzigd",
    report_col_elements: "Elementen",
    report_code_fix: "Voorgestelde oplossing",
    report_code_css: "Toe te voegen CSS",
    report_how_to_fix: "Zo lost u het op",
    report_wcag_link: "Het criterium begrijpen",
    report_review_title: "Controle nodig",
    report_review_intro: "Hierover kan een machine niet beslissen. Een mens moet elk ervan controleren.",
    report_third_title: "Inhoud van derden",
    report_third_intro: "Fouten in ingesloten inhoud van andere aanbieders (chat, kaarten, video). Ze tellen niet mee in de totalen; vraag de aanbieder ze op te lossen.",
    report_practice_title: "Aanbevolen praktijken",
    report_practice_intro: "Geen WCAG-fouten, maar ze maken de site makkelijker te gebruiken met hulptechnologie.",
    report_pages_title: "Gescande pagina's",
    report_skipped_one: "Overgeslagen pagina ({n})",
    report_skipped_other: "Overgeslagen pagina's ({n})",
    lock_locked: "Details vergrendeld",
    lock_counter: "{open} / {total} bevindingen tonen details",
    lock_count_one: "{n} vergrendeld",
    lock_count_other: "{n} vergrendeld",
    lock_cta_details: "Upgrade uw abonnement voor details van alle bevindingen",
    lock_cta_upgrade: "Bekijk abonnementen",
    lock_reason_limit: "Zonder account details van de 5 belangrijkste bevindingen; met een gratis account alle bevindingen",
    lock_reason_limit_paid: "Details van alle bevindingen zitten in betaalde abonnementen",
    lock_reason_aaa: "AAA-details zitten in Pro",
    lock_reason_summary: "Details voor de hele site zitten in betaalde abonnementen",
    export_summary_title: "Samenvattend rapport",
    export_summary_note: "Samenvattende export: score, aantallen en de titels van de eerste 5 bevindingen. Upgrade uw abonnement voor alle bevindingen.",
    export_summary_tag: "samenvatting",
    x_top_findings: "Eerste 5 bevindingen",
    export_signup: "Samenvattende PDF/Excel met een gratis account",
    x_sheet_summary: "Samenvatting",
    x_sheet_issues: "Problemen",
    x_sheet_pages: "Pagina's",
    x_sheet_skipped: "Overgeslagen",
    x_field: "Veld",
    x_value: "Waarde",
    x_site: "Website",
    x_start_url: "Startpagina",
    x_date: "Datum",
    x_duration: "Duur",
    x_standard: "Norm",
    x_device: "Apparaat",
    x_status: "Status",
    x_engine: "Engine",
    x_page: "Pagina",
    x_pass: "Ronde",
    x_criterion: "Criterium",
    x_criterion_title: "Naam criterium",
    x_level: "Niveau",
    x_severity: "Ernst",
    x_type: "Type",
    x_rule: "Regel",
    x_message: "Melding",
    x_selector: "Selector",
    x_html: "Foute code",
    x_remediation: "Zo lost u het op",
    x_fix: "Voorgestelde oplossing",
    x_link: "WCAG-link",
    x_reason: "Reden",
    x_http: "HTTP-status",
    fact_third_party: "Fouten van derden (apart geteld)",
    fact_overlay: "Toegankelijkheidswidget",
    fact_overlay_none: "Niet gevonden",
    fact_session: "Sessie",
    fact_session_clean: "Als nieuwe bezoeker (zonder cookies)",
    tag_stopped: "Gestopt",
    tag_failed: "Mislukt",
    tag_complete: "Voltooid",
    report_engine: "Accessfy Auditor v{v}",
    report_engine_name: "Accessfy Auditor",
    report_note_disclaimer: "Automatische controles vinden alleen wat een machine kan meten. Nul fouten betekent niet dat de site aan WCAG voldoet; toetsenbord, schermlezer en inhoud vragen nog steeds een mens.",
    report_calm_note: "Een automatische scan is geen bewijs van volledige conformiteit. Toetsenbord-, schermlezer- en inhoudscontrole vragen nog steeds een mens. Te beoordelen punten tellen niet mee in de score.",
    report_facts_title: "Deze scan",
    report_fact_engine: "Engine",
    std_a: "WCAG 2.2 \xB7 Niveau A",
    std_aa: "WCAG 2.2 \xB7 Niveau AA",
    std_aaa: "WCAG 2.2 \xB7 Niveau AAA",
    std_508: "Section 508",
    std_eaa: "EAA (EN 301 549)",
    std_ada: "ADA",
    std_scan_gate: "Gescand op WCAG 2.2 AAA \xB7 poortniveau {gate}",
    device_desktop: "Desktop",
    device_mobile: "Mobiel",
    device_both: "Desktop en mobiel",
    pass_base: "Zonder widget",
    pass_overlay: "Met de widget van de site",
    pass_afy: "Met accessfy.ai",
    skip_robots: "Geblokkeerd door robots.txt",
    skip_excluded: "Komt overeen met een overgeslagen woord of pad",
    skip_error: "Pagina gaf een fout",
    skip_timeout: "Pagina laadde te traag",
    skip_login: "Vereist inloggen",
    skip_limit: "Paginalimiet bereikt",
    skip_not_html: "Geen webpagina (bestand of download)",
    skip_action: "Link voert een actie uit (bijvoorbeeld uitloggen)",
    skip_other: "Overgeslagen",
    summary_page_tag: "Samenvatting",
    report_pct: "{n}%",
    report_level_aria: "Niveau {level}",
    report_data_table: "Gegevenstabel",
    fix_template_label: "Gratis sjabloonoplossing",
    sp_top_findings_one: "Belangrijkste bevinding",
    sp_top_findings_other: "Belangrijkste {n} bevindingen"
  }
};

// ../mcp-server/src/vendor/report-kit/i18n.ts
var KIT_MESSAGES = {
  tr: {
    rk_fix_howto_link: "W3C k\u0131lavuzu",
    rk_howto_imgAlt: "Resmin ne g\xF6sterdi\u011Fini anlatan k\u0131sa bir alt metin yaz\u0131n; resim yaln\u0131z s\xFCs ama\xE7l\u0131ysa bo\u015F alt metni kullan\u0131n.",
    rk_howto_inputImageAlt: "Resimli d\xFC\u011Fmenin alt metnine resmi de\u011Fil, d\xFC\u011Fmenin ne yapt\u0131\u011F\u0131n\u0131 yaz\u0131n (\xF6r. Ara).",
    rk_howto_svgAlt: 'SVG bir anlam ta\u015F\u0131yorsa role="img" ve onu anlatan bir aria-label ekleyin; yaln\u0131z s\xFCs ama\xE7l\u0131ysa aria-hidden="true" ile gizleyin.',
    rk_howto_formLabel: "Alana ne girilece\u011Fini s\xF6yleyen g\xF6r\xFCn\xFCr bir etiket ekleyin ve label \xF6\u011Fesiyle alana ba\u011Flay\u0131n; yer tutucu metin etiketin yerini tutmaz.",
    rk_howto_htmlLang: "Sayfan\u0131n ana dilini html \xF6\u011Fesinin lang \xF6zniteli\u011Fiyle belirtin; \xF6rne\u011Fin T\xFCrk\xE7e sayfa i\xE7in `tr`.",
    rk_howto_langValid: "lang \xF6zniteli\u011Fine ge\xE7erli bir dil kodu yaz\u0131n (\xF6r. `tr`, `en`, `nl`); b\xF6lge eklerken alt \xE7izgi de\u011Fil tire kullan\u0131n: `en-GB`.",
    rk_howto_buttonName: "D\xFC\u011Fmeye ne yapt\u0131\u011F\u0131n\u0131 s\xF6yleyen bir ad verin: g\xF6r\xFCn\xFCr bir metin ya da yaln\u0131z simge varsa onu anlatan bir aria-label.",
    rk_howto_linkName: "Ba\u011Flant\u0131ya nereye g\xF6t\xFCrd\xFC\u011F\xFCn\xFC s\xF6yleyen bir metin verin; yaln\u0131z simge ya da resim i\xE7eriyorsa onu anlatan bir ad ekleyin.",
    rk_howto_contrast: "Metin rengini zemine g\xF6re koyula\u015Ft\u0131r\u0131n ya da a\xE7\u0131n: normal metinde en az 4,5:1, b\xFCy\xFCk metinde en az 3:1 kontrast gerekir.",
    rk_howto_contrastEnhanced: "AAA i\xE7in kontrast\u0131 art\u0131r\u0131n: normal metinde en az 7:1, b\xFCy\xFCk metinde en az 4,5:1 gerekir.",
    rk_howto_iframeTitle: "\xC7er\xE7eveye i\xE7eri\u011Fini anlatan k\u0131sa bir title \xF6zniteli\u011Fi verin (\xF6r. Ofis konumu haritas\u0131).",
    rk_howto_tableHeaders: "Ba\u015Fl\u0131k h\xFCcrelerini `th` ile i\u015Faretleyin; s\xFCtun mu sat\u0131r m\u0131 ba\u015Fl\u0131\u011F\u0131 oldu\u011Funu `scope` ile belirtin (`col` ya da `row`).",
    rk_howto_duplicateId: "Her id de\u011Feri sayfada yaln\u0131z bir kez ge\xE7meli; yineleneni de\u011Fi\u015Ftirin ve ona ba\u015Fvuran `for` ya da aria-labelledby de\u011Ferlerini de g\xFCncelleyin.",
    rk_howto_ariaHiddenFocus: `aria-hidden="true" olan b\xF6l\xFCmdeki \xF6\u011Feler klavye oda\u011F\u0131 almamal\u0131: aria-hidden'\u0131 kald\u0131r\u0131n ya da bu \xF6\u011Feleri odak s\u0131ras\u0131ndan \xE7\u0131kar\u0131n.`,
    rk_howto_headingName: "Bo\u015F ba\u015Fl\u0131\u011Fa b\xF6l\xFCm\xFC anlatan bir metin yaz\u0131n; ba\u015Fl\u0131k gerekmiyorsa ba\u015Fl\u0131k \xF6\u011Fesini kald\u0131r\u0131n.",
    rk_locked_detail: "Ayr\u0131nt\u0131 planla a\xE7\u0131l\u0131r",
    rk_summary_note_none: "\xD6zet d\u0131\u015Fa aktarma: puan ve say\u0131lar. T\xFCm bulgular i\xE7in paketinizi y\xFCkseltin.",
    rk_summary_note_one: "\xD6zet d\u0131\u015Fa aktarma: puan, say\u0131lar ve en \xF6nemli bulgunun ba\u015Fl\u0131\u011F\u0131. T\xFCm bulgular i\xE7in paketinizi y\xFCkseltin.",
    rk_summary_note_other: "\xD6zet d\u0131\u015Fa aktarma: puan, say\u0131lar ve en \xF6nemli {n} bulgunun ba\u015Fl\u0131\u011F\u0131. T\xFCm bulgular i\xE7in paketinizi y\xFCkseltin."
  },
  en: {
    rk_fix_howto_link: "W3C guidance",
    rk_howto_imgAlt: "Write short alt text that says what the image shows; if the image is purely decorative, use empty alt text.",
    rk_howto_inputImageAlt: "For an image button, the alt text should say what the button does, not describe the picture (e.g. Search).",
    rk_howto_svgAlt: 'If the SVG conveys meaning, add role="img" and an aria-label that describes it; if it is purely decorative, hide it with aria-hidden="true".',
    rk_howto_formLabel: "Add a visible label that says what to enter and tie it to the field with a label element; placeholder text does not replace a label.",
    rk_howto_htmlLang: "Set the main language of the page with the lang attribute on the html element, for example `en` for an English page.",
    rk_howto_langValid: "Use a valid language code in the lang attribute (e.g. `en`, `tr`, `nl`); when adding a region, use a hyphen, not an underscore: `en-GB`.",
    rk_howto_buttonName: "Give the button a name that says what it does: visible text, or an aria-label that describes it if it only shows an icon.",
    rk_howto_linkName: "Give the link text that says where it goes; if it only contains an icon or image, add a name that describes it.",
    rk_howto_contrast: "Darken or lighten the text colour against its background: normal text needs at least 4.5:1 contrast, large text at least 3:1.",
    rk_howto_contrastEnhanced: "For AAA, raise the contrast: normal text needs at least 7:1, large text at least 4.5:1.",
    rk_howto_iframeTitle: "Give the frame a short title attribute that describes its content (e.g. Office location map).",
    rk_howto_tableHeaders: "Mark header cells with `th` and use `scope` to say whether each is a column or a row header (`col` or `row`).",
    rk_howto_duplicateId: "Each id value must appear only once on the page; change the duplicate and update any `for` or aria-labelledby values that point to it.",
    rk_howto_ariaHiddenFocus: 'Elements inside a part marked aria-hidden="true" must not receive keyboard focus: remove aria-hidden or take these elements out of the focus order.',
    rk_howto_headingName: "Give the empty heading text that describes its section; if no heading is needed, remove the heading element.",
    rk_locked_detail: "Details unlock with a plan",
    rk_summary_note_none: "Summary export: score and counts. Upgrade your plan for every finding.",
    rk_summary_note_one: "Summary export: score, counts and the title of the top finding. Upgrade your plan for every finding.",
    rk_summary_note_other: "Summary export: score, counts and the titles of the top {n} findings. Upgrade your plan for every finding."
  },
  nl: {
    rk_fix_howto_link: "W3C-richtlijn",
    rk_howto_imgAlt: "Schrijf een korte alt-tekst die zegt wat de afbeelding toont; is de afbeelding puur decoratief, gebruik dan een lege alt-tekst.",
    rk_howto_inputImageAlt: "Beschrijf bij een afbeeldingsknop in de alt-tekst wat de knop doet, niet de afbeelding (bijv. Zoeken).",
    rk_howto_svgAlt: 'Draagt de SVG betekenis, voeg dan role="img" toe en een aria-label die hem beschrijft; is hij puur decoratief, verberg hem dan met aria-hidden="true".',
    rk_howto_formLabel: "Voeg een zichtbaar label toe dat zegt wat er ingevuld moet worden en koppel het met een label-element aan het veld; placeholdertekst vervangt geen label.",
    rk_howto_htmlLang: "Geef de hoofdtaal van de pagina aan met het lang-attribuut op het html-element, bijvoorbeeld `nl` voor een Nederlandse pagina.",
    rk_howto_langValid: "Gebruik een geldige taalcode in het lang-attribuut (bijv. `nl`, `en`, `tr`); gebruik bij een regio een koppelteken, geen underscore: `en-GB`.",
    rk_howto_buttonName: "Geef de knop een naam die zegt wat hij doet: zichtbare tekst, of een aria-label die hem beschrijft als hij alleen een pictogram toont.",
    rk_howto_linkName: "Geef de link tekst die zegt waar hij heen gaat; bevat hij alleen een pictogram of afbeelding, voeg dan een naam toe die dat beschrijft.",
    rk_howto_contrast: "Maak de tekstkleur donkerder of lichter ten opzichte van de achtergrond: normale tekst heeft minstens 4,5:1 contrast nodig, grote tekst minstens 3:1.",
    rk_howto_contrastEnhanced: "Verhoog voor AAA het contrast: normale tekst heeft minstens 7:1 nodig, grote tekst minstens 4,5:1.",
    rk_howto_iframeTitle: "Geef het frame een kort title-attribuut dat de inhoud beschrijft (bijv. Kaart van de kantoorlocatie).",
    rk_howto_tableHeaders: "Markeer kopcellen met `th` en geef met `scope` aan of het een kolom- of rijkop is (`col` of `row`).",
    rk_howto_duplicateId: "Elke id-waarde mag maar \xE9\xE9n keer op de pagina voorkomen; wijzig de dubbele en werk de `for`- of aria-labelledby-waarden bij die ernaar verwijzen.",
    rk_howto_ariaHiddenFocus: 'Elementen in een deel met aria-hidden="true" mogen geen toetsenbordfocus krijgen: verwijder aria-hidden of haal ze uit de focusvolgorde.',
    rk_howto_headingName: "Geef de lege kop een tekst die de sectie beschrijft; is er geen kop nodig, verwijder dan het kopelement.",
    rk_locked_detail: "Details worden zichtbaar met een abonnement",
    rk_summary_note_none: "Samenvattende export: score en aantallen. Upgrade uw abonnement voor alle bevindingen.",
    rk_summary_note_one: "Samenvattende export: score, aantallen en de titel van de belangrijkste bevinding. Upgrade uw abonnement voor alle bevindingen.",
    rk_summary_note_other: "Samenvattende export: score, aantallen en de titels van de belangrijkste {n} bevindingen. Upgrade uw abonnement voor alle bevindingen."
  }
};
function normalizeLang(raw) {
  const p = String(raw ?? "").toLowerCase().split(/[-_]/)[0];
  return p === "tr" || p === "nl" ? p : "en";
}
function fill(msg, vars) {
  if (!vars) return msg;
  return msg.replace(/\{([a-zA-Z0-9_]+)\}/g, (m, k) => k in vars ? String(vars[k]) : m);
}
function translator(langRaw) {
  const lang = normalizeLang(langRaw);
  const ext = EXT_MESSAGES[lang];
  const kit = KIT_MESSAGES[lang];
  const nf = new Intl.NumberFormat(lang);
  const nf1 = new Intl.NumberFormat(lang, { minimumFractionDigits: 0, maximumFractionDigits: 1 });
  const df = new Intl.DateTimeFormat(lang, { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });
  const dd = new Intl.DateTimeFormat(lang, { day: "numeric", month: "short", timeZone: "UTC" });
  const t = (key, vars) => fill(ext[key] ?? kit[key] ?? key, vars);
  return {
    lang,
    t,
    tp: (base, n, vars) => t(`${base}_${n === 1 ? "one" : "other"}`, { n: nf.format(n), ...vars ?? {} }),
    num: (n) => nf.format(n),
    fixed1: (n) => nf1.format(n),
    dateTime: (v) => {
      const d = new Date(v);
      return Number.isNaN(d.getTime()) ? "-" : `${df.format(d)} UTC`;
    },
    date: (v) => {
      const d = new Date(v);
      return Number.isNaN(d.getTime()) ? "-" : dd.format(d);
    }
  };
}

// ../mcp-server/src/vendor/report-kit/gate.ts
var PLAN_EXPORT_MODE = {
  free: "summary",
  starter: "full",
  business: "full",
  enterprise: "full"
};
var SUMMARY_TOP = 5;
var PRICING_URL = "https://accessfy.ai/pricing";
var SIGNUP_URL = "https://accessfy.ai/register";
function isExportMode(v) {
  return EXPORT_MODES.includes(v);
}
function exportModeFor(acc) {
  if (!acc?.signedIn) return "none";
  if (isExportMode(acc.serverMode)) return acc.serverMode;
  const plan = String(acc.plan ?? "").toLowerCase();
  if (plan === "" || plan === "free") return "summary";
  return PLAN_EXPORT_MODE[plan] ?? "full";
}
function signupRequired(lang) {
  return { ok: false, reason: "signup_required", message: translator(lang).t("export_signup"), url: SIGNUP_URL };
}
var GATE_LEVELS = ["A", "AA", "AAA"];
var TOOL_SCAN_GATE_LEVEL = "AAA";
var GATE_CONTRACT = "afy-gate/1";
var GATE_SEVERITIES = ["critical", "serious", "moderate", "minor"];
var LEVEL_RANK = { A: 1, AA: 2, AAA: 3 };
function gateLevelOf(v) {
  const s = typeof v === "string" ? v.trim().toUpperCase() : "";
  return s === "A" || s === "AA" || s === "AAA" ? s : null;
}
function gateSeverityOf(v) {
  const s = typeof v === "string" ? v.trim().toLowerCase() : "";
  return GATE_SEVERITIES.includes(s) ? s : "moderate";
}
var emptySev = () => ({ critical: 0, serious: 0, moderate: 0, minor: 0 });
function rowLevel(row2) {
  return gateLevelOf(row2.level) ?? "AA";
}
function isGateRow(row2) {
  if (row2.locked === true) return false;
  if (row2.advisory === true || row2.kind === "advisory" || row2.kind === "review") return false;
  const c = row2.confidence;
  return c === void 0 || c === null || c === "" || c === "automated";
}
function rowInGate(row2, level) {
  return isGateRow(row2) && LEVEL_RANK[rowLevel(row2)] <= LEVEL_RANK[level];
}
var isRec = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
var nonNeg = (v) => typeof v === "number" && Number.isFinite(v) && v >= 0 ? Math.floor(v) : null;
function readGateTally(v) {
  if (!isRec(v) || v.contract !== GATE_CONTRACT || !isRec(v.byLevel)) return null;
  const byLevel = { A: emptySev(), AA: emptySev(), AAA: emptySev() };
  for (const l of GATE_LEVELS) {
    const src = v.byLevel[l];
    if (!isRec(src)) return null;
    for (const s of GATE_SEVERITIES) {
      const n = nonNeg(src[s]);
      if (n === null) return null;
      byLevel[l][s] = n;
    }
  }
  return { contract: GATE_CONTRACT, byLevel };
}
function gateCounts(view, level, opts = {}) {
  const v = isRec(view) ? view : {};
  const tally2 = readGateTally(v.gate);
  const bySeverity2 = emptySev();
  if (tally2) {
    for (const l of GATE_LEVELS) {
      if (LEVEL_RANK[l] > LEVEL_RANK[level]) continue;
      for (const s of GATE_SEVERITIES) bySeverity2[s] += tally2.byLevel[l][s];
    }
  } else {
    for (const r of Array.isArray(v.findings) ? v.findings : []) {
      if (!isRec(r)) continue;
      if (r.locked === true) {
        if (r.advisory === true) continue;
        if (gateLevelOf(r.level) === "AAA" && level !== "AAA") continue;
        bySeverity2[gateSeverityOf(r.severity)] += 1;
      } else if (rowInGate(r, level)) {
        bySeverity2[gateSeverityOf(r.severity)] += 1;
      }
    }
  }
  for (const r of opts.exclude ?? []) {
    if (!rowInGate(r, level)) continue;
    const s = gateSeverityOf(r.severity);
    if (bySeverity2[s] > 0) bySeverity2[s] -= 1;
  }
  const total = GATE_SEVERITIES.reduce((n, s) => n + bySeverity2[s], 0);
  return { level, scanLevel: TOOL_SCAN_GATE_LEVEL, total, bySeverity: bySeverity2, exact: tally2 !== null };
}
var SEV_RANK2 = { critical: 4, serious: 3, moderate: 2, minor: 1 };
function gateHits(counts, failOn) {
  if (failOn === "none") return 0;
  return GATE_SEVERITIES.filter((s) => SEV_RANK2[s] >= SEV_RANK2[failOn]).reduce((n, s) => n + counts.bySeverity[s], 0);
}
function gateLevelLabel(level, lang) {
  return translator(lang).t("std_scan_gate", { gate: level });
}

// ../mcp-server/src/advanced/gate.ts
var EXIT = { PASS: 0, GATE_FAILED: 1, USAGE: 2, SCAN_ERROR: 3, STOPPED_EARLY: 4 };
function gateRowOfFinding(f) {
  return { severity: f.severity, level: f.level, kind: f.kind, locked: f.locked, ...f.confidence ? { confidence: f.confidence } : {}, ...f.kind === "advisory" ? { advisory: true } : {} };
}
function gateRelevant(f, level) {
  if (f.ignored === true) return false;
  return rowInGate(gateRowOfFinding(f), level);
}
function severityHits(page2, failOn, level, newFps) {
  const hit = (f) => gateRelevant(f, level) && atOrAbove(f.severity, failOn);
  if (newFps) return page2.findings.filter((f) => newFps.has(f.fp) && hit(f)).length;
  if (page2.source === "counts") {
    return Object.entries(page2.gateBySeverity).filter(([s]) => atOrAbove(s, failOn)).reduce((n, [, c]) => n + c, 0);
  }
  const rows = page2.findings.filter((f) => f.ignored !== true).map(gateRowOfFinding);
  const exclude = page2.findings.filter((f) => f.ignored === true && !f.locked).map(gateRowOfFinding);
  const counts = page2.gateTally ? gateCounts({ gate: page2.gateTally }, level, { exclude }) : gateCounts({ findings: rows }, level);
  return gateHits(counts, failOn);
}
function fmtScore(s, lang = "en") {
  if (s === null) return "\u2014";
  return formatScoreNumber(s, lang);
}
function evaluateGate(pages, opts, t, ctx = {}) {
  const newByPath = ctx.newFindings ? new Set(ctx.newFindings.map((f) => f.fp)) : null;
  const verdicts = pages.map((p) => {
    if (!p.ok) return { url: p.url, passed: false, reasons: [p.error ? `${t.gateNoScore}: ${p.error}` : t.gateNoScore] };
    const reasons = [];
    if (p.score !== null && p.score < opts.minScore) reasons.push(t.gateScore(fmtScore(p.score, t.lang), opts.minScore));
    const onlyNewSet = opts.onlyNew ? newByPath ?? /* @__PURE__ */ new Set() : null;
    if (onlyNewSet && opts.failOn === "none") {
      const nw = p.findings.filter((f) => onlyNewSet.has(f.fp) && gateRelevant(f, opts.level)).length;
      if (nw > 0) reasons.push(t.gateNew(nw));
    } else if (opts.failOn !== "none") {
      const hits = severityHits(p, opts.failOn, opts.level, onlyNewSet);
      if (hits > 0) reasons.push(onlyNewSet ? `${t.gateNew(hits)} (${t.severity[opts.failOn]}+)` : t.gateSeverity(hits, t.severity[opts.failOn]));
    }
    return { url: p.url, passed: reasons.length === 0, reasons };
  });
  const measured = verdicts.filter((v, i) => pages[i]?.ok);
  const gateFailed = measured.some((v) => !v.passed);
  const scanError = pages.some((p) => !p.ok);
  const exitCode = gateFailed ? EXIT.GATE_FAILED : scanError ? EXIT.SCAN_ERROR : ctx.stoppedEarly ? EXIT.STOPPED_EARLY : EXIT.PASS;
  return { passed: exitCode === EXIT.PASS, pages: verdicts, exitCode };
}

// ../mcp-server/src/advanced/i18n.ts
var plural = (n, one, many) => n === 1 ? one : many;
var EN_TABLE = {
  en: {
    /** Puan metni biçimi için dil (fmtScore). */
    lang: "en",
    title: "Accessfy accessibility audit",
    score: "Score",
    noScore: "no score (the page could not be measured)",
    passed: "PASSED",
    failed: "FAILED",
    notScanned: "NOT SCANNED",
    stoppedEarlyTag: "STOPPED EARLY",
    severity: { critical: "critical", serious: "serious", moderate: "moderate", minor: "minor" },
    /** Rozet metni (büyük harf dile göre hazır: Türkçede İ). */
    badge: { critical: "CRITICAL", serious: "SERIOUS", moderate: "MODERATE", minor: "MINOR" },
    colSeverity: "Severity",
    colRule: "Rule",
    colCriterion: "WCAG",
    colElement: "Element",
    colPage: "Page",
    colStatus: "Status",
    colBefore: "Before",
    colAfter: "After",
    colResult: "Result",
    colLocked: "Locked",
    // Başlık sayısı = Chrome uzantısının ana ekrandaki "Violations" alanı (wcagIssueCount; öneriler ayrı, V16/C14 11.12).
    findings: (n) => `${n} ${plural(n, "violation", "violations")}`,
    lockedRow: "locked",
    lockedNotice: (n, url) => `${n} ${plural(n, "finding", "findings")} locked \u2014 upgrade your plan to see details: ${url}`,
    lockedShort: (n) => `${n} ${plural(n, "finding", "findings")} locked`,
    advisories: (n) => `${n} ${plural(n, "improvement suggestion", "improvement suggestions")}`,
    // G4-14 (inceleme 4): tek terim "Improvement suggestions" (başlık ve sütun aynı).
    colAdvisories: "Improvement suggestions",
    // G4-3 (inceleme 4): satır sınıfı. İnceleme satırı ihlal tablosunda etiketli; öneriler ayrı başlık altında (ihlal sayısına girmez).
    reviewTag: "needs review",
    suggestionsTitle: (n) => `Improvement suggestions: ${n} (best practice, not WCAG violations)`,
    ignoredByConfig: (n) => `${n} ${plural(n, "finding", "findings")} ignored by config`,
    configError: (why) => `The settings file is not valid: ${why}`,
    moreRows: (n) => `\u2026 and ${n} more (use --json for the full list)`,
    multiPagePlan: "Multi-page scanning is available on the Pro plan",
    multiPageStopped: (url) => `Only the first page was scanned. See plans: ${url}`,
    quotaStopped: (n) => `Your monthly scan quota is used up. Stopped after ${n} ${plural(n, "page", "pages")}.`,
    planStopped: "Your plan does not include this. Upgrade to continue.",
    runPagesStopped: (url) => `Your plan's page limit per run is reached. The remaining pages were not scanned. Scan fewer pages (--max-pages / max-pages) or see plans: ${url}`,
    ciPlanStopped: (url) => `CI checks need the Pro plan or above; your API key's plan does not include them. See plans: ${url}`,
    authStopped: "The API key was rejected. Remaining pages were not scanned.",
    rateWait: (s) => `Rate limited: waiting ${s}s as the server asked`,
    scanning: (i, n, url) => `Scanning ${i}/${n}: ${url}`,
    runSummary: (n, lowest) => `${n} ${plural(n, "page", "pages")} scanned \xB7 lowest score ${lowest}`,
    notScannedCount: (n) => `${n} ${plural(n, "page", "pages")} not scanned`,
    gateScore: (s, min) => `score ${s} is below the minimum ${min}`,
    gateSeverity: (n, sev) => `${n} ${plural(n, "finding", "findings")} at ${sev} or above`,
    gateNew: (n) => `${n} new ${plural(n, "finding", "findings")} since the baseline`,
    gateServer: "the server marked this page as failed",
    gateNoScore: "the page could not be measured",
    baselineTitle: "Changes since the baseline",
    baselineLine: (nw, fixed, same) => `Baseline: ${nw} new \xB7 ${fixed} fixed \xB7 ${same} unchanged`,
    scoreChange: (from, to, delta) => `score ${from} \u2192 ${to} (${delta})`,
    baselineWritten: (file, n) => `Baseline written: ${file} (${n} ${plural(n, "finding", "findings")})`,
    baselineLockedNote: "Locked findings and findings that are not listed are not compared, because their details are hidden; they do not fail the gate.",
    notCompared: (n) => `${n} ${plural(n, "finding", "findings")} could not be compared (locked or not listed)`,
    baselineSkipped: (n) => `${n} ${plural(n, "page has", "pages have")} counts only and ${plural(n, "was", "were")} not compared`,
    baselineReadError: (file) => `The baseline file could not be read: ${file}`,
    baselineWriteError: (file, why) => `The baseline file could not be written: ${file}. ${why}`,
    onlyNewNeedsBaseline: '--only-new needs --baseline <file> (or "baseline" in the settings file)',
    updateBaselineNeedsBaseline: '--update-baseline needs --baseline <file> (or "baseline" in the settings file)',
    unknownOption: (opt) => `Unknown option: ${opt}`,
    diffUsage: "Usage: accessfy diff <before.json> <after.json> [--markdown] [--json] [--lang en|tr|nl]",
    baselineInvalid: (reason) => `The baseline file is not valid: ${reason}`,
    noUrls: "There are no URLs to scan.",
    invalidUrl: (url, why) => `Invalid URL ${url}: ${why}`,
    sitemapError: (why) => `The sitemap could not be read: ${why}`,
    sitemapFound: (n, m) => `Sitemap: ${n} ${plural(n, "URL", "URLs")} found, scanning ${m}`,
    sitemapSkipped: (n, hosts) => `Sitemap: ${n} ${plural(n, "URL was", "URLs were")} skipped because ${plural(n, "it is", "they are")} on another site or not http(s) (${hosts}). Only URLs on the sitemap's own site are scanned.`,
    sitemapRedirected: (from, to) => `Sitemap: ${from} redirected to ${to}; URLs on ${to} are scanned.`,
    maxPagesCut: (n, max) => `${n} URLs given; scanning the first ${max} (--max-pages)`,
    maxPagesCapped: (configured, max) => `"maxPages": ${configured} in the settings file is above the CLI limit; at most ${max} pages are scanned`,
    outHidden: (file) => `${file}: Accessfy does not write to files or folders whose name starts with a dot (such as .git or .env). Choose another name.`,
    liveIgnored: "--live works only for a single page without CI options or a settings file with CI fields; it was ignored for this run.",
    // PR yorumu / iş özeti
    reportTitle: "Accessfy accessibility report",
    scoreLine: "Score",
    newLabel: "New",
    fixedLabel: "Fixed",
    unchangedLabel: "Unchanged",
    diffCounts: (nw, fixed, same) => `**${nw}** new \xB7 **${fixed}** fixed \xB7 **${same}** unchanged`,
    showing: (k, n) => `Showing ${k} of ${n}.`,
    noChanges: "No new or fixed findings.",
    newPage: "new page",
    footer: "Automated checks find only part of WCAG issues: 0 findings does not mean the page conforms.",
    artifactsTitle: "Report files",
    sarifNote: "SARIF for GitHub code scanning",
    gateTitle: "Gate",
    gatePassed: "Passed",
    gateFailed: "Failed"
  }
};
var en = EN_TABLE.en;
var TR_TABLE = {
  tr: {
    lang: "tr",
    title: "Accessfy eri\u015Filebilirlik denetimi",
    score: "Puan",
    noScore: "puan yok (sayfa \xF6l\xE7\xFClemedi)",
    passed: "GE\xC7T\u0130",
    failed: "KALDI",
    notScanned: "TARANMADI",
    stoppedEarlyTag: "ERKEN DURDU",
    severity: { critical: "kritik", serious: "ciddi", moderate: "orta", minor: "d\xFC\u015F\xFCk" },
    badge: { critical: "KR\u0130T\u0130K", serious: "C\u0130DD\u0130", moderate: "ORTA", minor: "D\xDC\u015E\xDCK" },
    colSeverity: "\xD6nem",
    colRule: "Kural",
    colCriterion: "WCAG",
    colElement: "\xD6\u011Fe",
    colPage: "Sayfa",
    colStatus: "Durum",
    colBefore: "\xD6nce",
    colAfter: "Sonra",
    colResult: "Sonu\xE7",
    colLocked: "Kilitli",
    findings: (n) => `${n} ihlal`,
    lockedRow: "kilitli",
    lockedNotice: (n, url) => `${n} bulgu kilitli \u2014 ayr\u0131nt\u0131 i\xE7in plan\u0131n\u0131z\u0131 y\xFCkseltin: ${url}`,
    lockedShort: (n) => `${n} bulgu kilitli`,
    advisories: (n) => `${n} iyile\u015Ftirme \xF6nerisi`,
    colAdvisories: "\u0130yile\u015Ftirme \xF6nerisi",
    reviewTag: "inceleme gerekli",
    suggestionsTitle: (n) => `\u0130yile\u015Ftirme \xF6nerileri: ${n} (en iyi uygulama, WCAG ihlali de\u011Fil)`,
    ignoredByConfig: (n) => `${n} bulgu ayar dosyas\u0131yla yok say\u0131ld\u0131`,
    configError: (why) => `Ayar dosyas\u0131 ge\xE7ersiz: ${why}`,
    moreRows: (n) => `\u2026 ve ${n} bulgu daha (tam liste i\xE7in --json)`,
    multiPagePlan: "\xC7ok sayfa taramas\u0131 Pro planla a\xE7\u0131l\u0131r",
    multiPageStopped: (url) => `Yaln\u0131z ilk sayfa tarand\u0131. Planlar: ${url}`,
    quotaStopped: (n) => `Ayl\u0131k tarama kotan\u0131z doldu. ${n} sayfadan sonra durduruldu.`,
    planStopped: "Plan\u0131n\u0131z bunu i\xE7ermiyor. S\xFCrd\xFCrmek i\xE7in plan\u0131 y\xFCkseltin.",
    runPagesStopped: (url) => `Plan\u0131n\u0131z\u0131n ko\u015Fu ba\u015F\u0131na sayfa s\u0131n\u0131r\u0131 doldu. Kalan sayfalar taranmad\u0131. Daha az sayfa taray\u0131n (--max-pages / max-pages) ya da planlara bak\u0131n: ${url}`,
    ciPlanStopped: (url) => `CI denetimi Pro ve \xFCzeri planlarda; API anahtar\u0131n\u0131z\u0131n plan\u0131 bunu i\xE7ermiyor. Planlar: ${url}`,
    authStopped: "API anahtar\u0131 reddedildi. Kalan sayfalar taranmad\u0131.",
    rateWait: (s) => `\u0130stek s\u0131n\u0131r\u0131: sunucunun istedi\u011Fi gibi ${s} sn bekleniyor`,
    scanning: (i, n, url) => `Taran\u0131yor ${i}/${n}: ${url}`,
    runSummary: (n, lowest) => `${n} sayfa tarand\u0131 \xB7 en d\xFC\u015F\xFCk puan ${lowest}`,
    notScannedCount: (n) => `${n} sayfa taranmad\u0131`,
    gateScore: (s, min) => `puan ${s}, en d\xFC\u015F\xFCk kabul ${min} de\u011Ferinin alt\u0131nda`,
    gateSeverity: (n, sev) => `${sev} ya da daha a\u011F\u0131r ${n} bulgu`,
    gateNew: (n) => `temel \xE7izgiden bu yana ${n} yeni bulgu`,
    gateServer: "sunucu bu sayfay\u0131 ba\u015Far\u0131s\u0131z sayd\u0131",
    gateNoScore: "sayfa \xF6l\xE7\xFClemedi",
    baselineTitle: "Temel \xE7izgiden bu yana de\u011Fi\u015Fiklikler",
    baselineLine: (nw, fixed, same) => `Temel \xE7izgi: ${nw} yeni \xB7 ${fixed} d\xFCzelen \xB7 ${same} s\xFCren`,
    scoreChange: (from, to, delta) => `puan ${from} \u2192 ${to} (${delta})`,
    baselineWritten: (file, n) => `Temel \xE7izgi yaz\u0131ld\u0131: ${file} (${n} bulgu)`,
    baselineLockedNote: "Kilitli ve listelenmemi\u015F bulgular kar\u015F\u0131la\u015Ft\u0131r\u0131lmaz, \xE7\xFCnk\xFC ayr\u0131nt\u0131lar\u0131 gizlidir; kap\u0131y\u0131 d\xFC\u015F\xFCrmezler.",
    notCompared: (n) => `${n} bulgu kar\u015F\u0131la\u015Ft\u0131r\u0131lamad\u0131 (kilitli ya da listelenmemi\u015F)`,
    baselineSkipped: (n) => `${n} sayfada yaln\u0131z say\u0131 var, kar\u015F\u0131la\u015Ft\u0131r\u0131lmad\u0131`,
    baselineReadError: (file) => `Temel \xE7izgi dosyas\u0131 okunamad\u0131: ${file}`,
    baselineWriteError: (file, why) => `Temel \xE7izgi dosyas\u0131 yaz\u0131lamad\u0131: ${file}. ${why}`,
    onlyNewNeedsBaseline: '--only-new i\xE7in --baseline <dosya> gerekli (ya da ayar dosyas\u0131nda "baseline")',
    updateBaselineNeedsBaseline: '--update-baseline i\xE7in --baseline <dosya> gerekli (ya da ayar dosyas\u0131nda "baseline")',
    unknownOption: (opt) => `Bilinmeyen se\xE7enek: ${opt}`,
    diffUsage: "Kullan\u0131m: accessfy diff <\xF6nce.json> <sonra.json> [--markdown] [--json] [--lang en|tr|nl]",
    baselineInvalid: (reason) => `Temel \xE7izgi dosyas\u0131 ge\xE7ersiz: ${reason}`,
    noUrls: "Taranacak adres yok.",
    invalidUrl: (url, why) => `Ge\xE7ersiz adres ${url}: ${why}`,
    sitemapError: (why) => `Site haritas\u0131 okunamad\u0131: ${why}`,
    sitemapFound: (n, m) => `Site haritas\u0131: ${n} adres bulundu, ${m} tanesi taranacak`,
    sitemapSkipped: (n, hosts) => `Site haritas\u0131: ${n} adres ba\u015Fka bir sitede ya da http(s) d\u0131\u015F\u0131 oldu\u011Fu i\xE7in atland\u0131 (${hosts}). Yaln\u0131z site haritas\u0131n\u0131n kendi sitesindeki adresler taran\u0131r.`,
    sitemapRedirected: (from, to) => `Site haritas\u0131: ${from} adresi ${to} adresine y\xF6nlendirdi; ${to} \xFCzerindeki adresler taran\u0131r.`,
    maxPagesCut: (n, max) => `${n} adres verildi; ilk ${max} tanesi taranacak (--max-pages)`,
    maxPagesCapped: (configured, max) => `Ayar dosyas\u0131ndaki "maxPages": ${configured}, CLI s\u0131n\u0131r\u0131n\u0131 a\u015F\u0131yor; en \xE7ok ${max} sayfa taran\u0131r`,
    outHidden: (file) => `${file}: Accessfy ad\u0131 nokta ile ba\u015Flayan dosya ya da klas\xF6rlere (.git, .env gibi) yazmaz. Ba\u015Fka bir ad se\xE7in.`,
    liveIgnored: "--live yaln\u0131z CI se\xE7ene\u011Fi (ya da CI alanl\u0131 ayar dosyas\u0131) olmadan tek sayfada \xE7al\u0131\u015F\u0131r; bu ko\u015Fuda yok say\u0131ld\u0131.",
    reportTitle: "Accessfy eri\u015Filebilirlik raporu",
    scoreLine: "Puan",
    newLabel: "Yeni",
    fixedLabel: "D\xFCzelen",
    unchangedLabel: "S\xFCren",
    diffCounts: (nw, fixed, same) => `**${nw}** yeni \xB7 **${fixed}** d\xFCzelen \xB7 **${same}** s\xFCren`,
    showing: (k, n) => `${n} sat\u0131rdan ${k} tanesi g\xF6steriliyor.`,
    noChanges: "Yeni ya da d\xFCzelen bulgu yok.",
    newPage: "yeni sayfa",
    footer: "Otomatik denetim WCAG sorunlar\u0131n\u0131n yaln\u0131z bir b\xF6l\xFCm\xFCn\xFC bulur: 0 bulgu, sayfan\u0131n uyumlu oldu\u011Fu anlam\u0131na gelmez.",
    artifactsTitle: "Rapor dosyalar\u0131",
    sarifNote: "GitHub kod taramas\u0131 i\xE7in SARIF",
    gateTitle: "Kap\u0131",
    gatePassed: "Ge\xE7ti",
    gateFailed: "Kald\u0131"
  }
};
var tr = TR_TABLE.tr;
var pluralNl = plural;
var NL_TABLE = {
  nl: {
    lang: "nl",
    title: "Accessfy-toegankelijkheidsaudit",
    score: "Score",
    noScore: "geen score (de pagina kon niet worden gemeten)",
    passed: "GESLAAGD",
    failed: "MISLUKT",
    notScanned: "NIET GESCAND",
    stoppedEarlyTag: "VROEG GESTOPT",
    severity: { critical: "kritiek", serious: "ernstig", moderate: "matig", minor: "gering" },
    badge: { critical: "KRITIEK", serious: "ERNSTIG", moderate: "MATIG", minor: "GERING" },
    colSeverity: "Ernst",
    colRule: "Regel",
    colCriterion: "WCAG",
    colElement: "Element",
    colPage: "Pagina",
    colStatus: "Status",
    colBefore: "Voor",
    colAfter: "Na",
    colResult: "Resultaat",
    colLocked: "Vergrendeld",
    findings: (n) => `${n} ${pluralNl(n, "overtreding", "overtredingen")}`,
    lockedRow: "vergrendeld",
    lockedNotice: (n, url) => `${n} ${pluralNl(n, "bevinding", "bevindingen")} vergrendeld \u2014 upgrade uw abonnement voor details: ${url}`,
    lockedShort: (n) => `${n} ${pluralNl(n, "bevinding", "bevindingen")} vergrendeld`,
    advisories: (n) => `${n} ${pluralNl(n, "verbeteraanbeveling", "verbeteraanbevelingen")}`,
    colAdvisories: "Verbeteraanbevelingen",
    reviewTag: "controle nodig",
    suggestionsTitle: (n) => `Verbeteraanbevelingen: ${n} (aanbevolen praktijk, geen WCAG-overtredingen)`,
    ignoredByConfig: (n) => `${n} ${pluralNl(n, "bevinding", "bevindingen")} genegeerd door het instellingenbestand`,
    configError: (why) => `Het instellingenbestand is ongeldig: ${why}`,
    moreRows: (n) => `\u2026 en nog ${n} (gebruik --json voor de volledige lijst)`,
    multiPagePlan: "Scannen van meerdere pagina's zit in het Pro-abonnement",
    multiPageStopped: (url) => `Alleen de eerste pagina is gescand. Bekijk abonnementen: ${url}`,
    quotaStopped: (n) => `Uw maandelijkse scantegoed is op. Gestopt na ${n} ${pluralNl(n, "pagina", "pagina's")}.`,
    planStopped: "Uw abonnement bevat dit niet. Upgrade om verder te gaan.",
    runPagesStopped: (url) => `De paginalimiet per run van uw abonnement is bereikt. De overige pagina's zijn niet gescand. Scan minder pagina's (--max-pages / max-pages) of bekijk de abonnementen: ${url}`,
    ciPlanStopped: (url) => `CI-controles vragen het Pro-abonnement of hoger; het abonnement van uw API-sleutel bevat ze niet. Bekijk abonnementen: ${url}`,
    authStopped: "De API-sleutel is geweigerd. De overige pagina's zijn niet gescand.",
    rateWait: (s) => `Aanvraaglimiet: ${s} s wachten zoals de server vroeg`,
    scanning: (i, n, url) => `Scannen ${i}/${n}: ${url}`,
    runSummary: (n, lowest) => `${n} ${pluralNl(n, "pagina", "pagina's")} gescand \xB7 laagste score ${lowest}`,
    notScannedCount: (n) => `${n} ${pluralNl(n, "pagina", "pagina's")} niet gescand`,
    gateScore: (s, min) => `score ${s} ligt onder het minimum ${min}`,
    gateSeverity: (n, sev) => `${n} ${pluralNl(n, "bevinding", "bevindingen")} met ernst ${sev} of hoger`,
    gateNew: (n) => `${n} ${pluralNl(n, "nieuwe bevinding", "nieuwe bevindingen")} sinds de basislijn`,
    gateServer: "de server heeft deze pagina als mislukt gemarkeerd",
    gateNoScore: "de pagina kon niet worden gemeten",
    baselineTitle: "Wijzigingen sinds de basislijn",
    baselineLine: (nw, fixed, same) => `Basislijn: ${nw} nieuw \xB7 ${fixed} opgelost \xB7 ${same} ongewijzigd`,
    scoreChange: (from, to, delta) => `score ${from} \u2192 ${to} (${delta})`,
    baselineWritten: (file, n) => `Basislijn geschreven: ${file} (${n} ${pluralNl(n, "bevinding", "bevindingen")})`,
    baselineLockedNote: "Vergrendelde en niet-vermelde bevindingen worden niet vergeleken, omdat hun details verborgen zijn; ze laten de poort niet mislukken.",
    notCompared: (n) => `${n} ${pluralNl(n, "bevinding", "bevindingen")} konden niet worden vergeleken (vergrendeld of niet vermeld)`,
    baselineSkipped: (n) => `${n} ${pluralNl(n, "pagina heeft", "pagina's hebben")} alleen aantallen en ${pluralNl(n, "is", "zijn")} niet vergeleken`,
    baselineReadError: (file) => `Het basislijnbestand kon niet worden gelezen: ${file}`,
    baselineWriteError: (file, why) => `Het basislijnbestand kon niet worden geschreven: ${file}. ${why}`,
    onlyNewNeedsBaseline: '--only-new heeft --baseline <bestand> nodig (of "baseline" in het instellingenbestand)',
    updateBaselineNeedsBaseline: '--update-baseline heeft --baseline <bestand> nodig (of "baseline" in het instellingenbestand)',
    unknownOption: (opt) => `Onbekende optie: ${opt}`,
    diffUsage: "Gebruik: accessfy diff <voor.json> <na.json> [--markdown] [--json] [--lang en|tr|nl]",
    baselineInvalid: (reason) => `Het basislijnbestand is ongeldig: ${reason}`,
    noUrls: "Er zijn geen adressen om te scannen.",
    invalidUrl: (url, why) => `Ongeldig adres ${url}: ${why}`,
    sitemapError: (why) => `De sitemap kon niet worden gelezen: ${why}`,
    sitemapFound: (n, m) => `Sitemap: ${n} ${pluralNl(n, "adres", "adressen")} gevonden, ${m} worden gescand`,
    sitemapSkipped: (n, hosts) => `Sitemap: ${n} ${pluralNl(n, "adres is", "adressen zijn")} overgeslagen omdat ${pluralNl(n, "het", "ze")} op een andere website ${pluralNl(n, "staat", "staan")} of geen http(s) ${pluralNl(n, "is", "zijn")} (${hosts}). Alleen adressen op de eigen website van de sitemap worden gescand.`,
    sitemapRedirected: (from, to) => `Sitemap: ${from} stuurde door naar ${to}; adressen op ${to} worden gescand.`,
    maxPagesCut: (n, max) => `${n} adressen opgegeven; de eerste ${max} worden gescand (--max-pages)`,
    maxPagesCapped: (configured, max) => `"maxPages": ${configured} in het instellingenbestand is hoger dan de CLI-limiet; er worden maximaal ${max} pagina's gescand`,
    outHidden: (file) => `${file}: Accessfy schrijft niet naar bestanden of mappen waarvan de naam met een punt begint (zoals .git of .env). Kies een andere naam.`,
    liveIgnored: "--live werkt alleen voor \xE9\xE9n pagina zonder CI-opties of een instellingenbestand met CI-velden; het is voor deze run genegeerd.",
    reportTitle: "Accessfy-toegankelijkheidsrapport",
    scoreLine: "Score",
    newLabel: "Nieuw",
    fixedLabel: "Opgelost",
    unchangedLabel: "Ongewijzigd",
    diffCounts: (nw, fixed, same) => `**${nw}** nieuw \xB7 **${fixed}** opgelost \xB7 **${same}** ongewijzigd`,
    showing: (k, n) => `${k} van ${n} getoond.`,
    noChanges: "Geen nieuwe of opgeloste bevindingen.",
    newPage: "nieuwe pagina",
    footer: "Automatische controles vinden maar een deel van de WCAG-problemen: 0 bevindingen betekent niet dat de pagina conform is.",
    artifactsTitle: "Rapportbestanden",
    sarifNote: "SARIF voor GitHub code scanning",
    gateTitle: "Poort",
    gatePassed: "Geslaagd",
    gateFailed: "Mislukt"
  }
};
var nl = NL_TABLE.nl;
var DICTS = { en, tr, nl };
function messages(lang) {
  return DICTS[lang];
}
function resolveLang(flag, env = {}) {
  const pick = (v) => {
    const s = (v ?? "").trim().toLowerCase();
    if (s === "" || s === "c" || s === "posix") return null;
    const is = (code) => s === code || s.startsWith(`${code}_`) || s.startsWith(`${code}-`) || s.startsWith(`${code}.`);
    return is("tr") ? "tr" : is("nl") ? "nl" : "en";
  };
  if (flag !== void 0 && flag.trim() !== "") {
    const f = flag.trim().toLowerCase();
    if (f === "tr" || f === "en" || f === "nl") return f;
  }
  return pick(env.ACCESSFY_LANG) ?? pick(env.LC_ALL) ?? pick(env.LC_MESSAGES) ?? pick(env.LANG) ?? "en";
}

// ../mcp-server/src/advanced/plan.ts
var PLAN_MULTI_PAGE = {
  free: false,
  starter: true,
  business: true,
  enterprise: true
};
function multiPageAllowed(info) {
  if (!info) return null;
  if (info.tier === "anon") return false;
  const plan = (info.plan ?? "").toLowerCase();
  if (plan === "") return info.tier === "free" ? false : info.tier === "paid" ? true : null;
  if (Object.prototype.hasOwnProperty.call(PLAN_MULTI_PAGE, plan)) return PLAN_MULTI_PAGE[plan];
  return true;
}
var PRICING_URL2 = "https://accessfy.ai/pricing";

// ../mcp-server/src/advanced/markdown.ts
var MAX_DIFF_ROWS = 10;
function mdEscape2(s) {
  return String(s ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").replace(/[\\\x60*_{}[\]()#+!|<>~]/g, (c) => `\\${c}`).replace(/&/g, "&amp;").trim();
}
function mdCode(s, max = 80) {
  const clean = s.replace(/[\r\n|]/g, " ").trim();
  const clipped = clean.length > max ? `${clean.slice(0, max - 1)}\u2026` : clean;
  return clipped ? `\`${clipped.replace(/\x60/g, "'")}\`` : "\u2014";
}
function scoreArrow(before, after, lang = "en") {
  if (after === null) return "\u2014";
  if (before === null) return `**${fmtScore(after, lang)}**`;
  const d = Math.round((after - before) * 10) / 10;
  const mark = d > 0 ? `\u25B2 +${fmtScore(d, lang)}` : d < 0 ? `\u25BC \u2212${fmtScore(Math.abs(d), lang)}` : "=";
  return `${fmtScore(before, lang)} \u2192 **${fmtScore(after, lang)}** ${mark}`;
}
function row(t, change, f) {
  const rule = f.locked ? `\u{1F512} ${t.lockedRow}` : mdEscape2(f.rule) || "\u2014";
  const where2 = f.locked ? "\u2014" : mdCode(f.selector ?? "");
  return `| ${change} | ${t.severity[f.severity]} | ${rule} | ${mdEscape2(f.path)} | ${where2} |`;
}
function diffMarkdown(t, diff, opts = {}) {
  const max = opts.maxRows ?? MAX_DIFF_ROWS;
  const lines = [];
  lines.push(`**${t.scoreLine}:** ${scoreArrow(diff.scoreBefore, diff.scoreAfter, t.lang)}`);
  lines.push("");
  lines.push(t.diffCounts(diff.newFindings.length, diff.fixedFindings.length, diff.persisting.length));
  const rows = [
    ...diff.newFindings.map((f) => row(t, `\u{1F195} ${t.newLabel}`, f)),
    ...diff.fixedFindings.map((f) => row(t, `\u2705 ${t.fixedLabel}`, f))
  ];
  lines.push("");
  if (rows.length === 0) {
    lines.push(t.noChanges);
  } else {
    lines.push(`| ${t.colStatus} | ${t.colSeverity} | ${t.colRule} | ${t.colPage} | ${t.colElement} |`);
    lines.push("| --- | --- | --- | --- | --- |");
    lines.push(...rows.slice(0, max));
    if (rows.length > max) {
      lines.push("");
      lines.push(`_${t.showing(max, rows.length)}_`);
    }
  }
  if (diff.pages.length > 1) {
    lines.push("");
    lines.push(`| ${t.colPage} | ${t.colBefore} | ${t.colAfter} |`);
    lines.push("| --- | ---: | ---: |");
    for (const p of diff.pages.slice(0, max)) {
      lines.push(`| ${mdEscape2(p.path)}${p.added ? ` _(${t.newPage})_` : ""} | ${fmtScore(p.before, t.lang)} | ${scoreArrow(p.before, p.after, t.lang)} |`);
    }
    if (diff.pages.length > max) lines.push("", `_${t.showing(max, diff.pages.length)}_`);
  }
  if ((diff.uncomparable ?? 0) > 0) {
    lines.push("");
    lines.push(`_${t.notCompared(diff.uncomparable)}_`);
  }
  if (diff.lockedAfter > 0) {
    lines.push("");
    lines.push(`\u{1F512} **${t.lockedShort(diff.lockedAfter)}** \u2014 [${PRICING_URL2.replace(/^https:\/\//, "")}](${PRICING_URL2})`);
  }
  return lines.join("\n");
}

// ../mcp-server/src/advanced/normalize.ts
var isObj3 = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
var str = (v) => typeof v === "string" ? v : "";
function normalizeScore2(v) {
  return typeof v === "number" && Number.isFinite(v) && v >= 0 && v <= 100 ? v : null;
}
function levelOf(v) {
  return v === "A" || v === "AA" || v === "AAA" ? v : void 0;
}
function count(v) {
  return typeof v === "number" && Number.isFinite(v) && v > 0 ? Math.floor(v) : 0;
}
function toolView(data) {
  if (isObj3(data.report) && Array.isArray(data.report.findings)) return data.report;
  if (typeof data.contract === "string" && data.contract.startsWith("afy-tool-audit/") && Array.isArray(data.findings)) return data;
  return null;
}
function planOf(view) {
  const lock = view && isObj3(view.lock) ? view.lock : null;
  if (!lock) return null;
  const plan = typeof lock.plan === "string" ? lock.plan : null;
  const tier = typeof lock.tier === "string" ? lock.tier : null;
  return plan === null && tier === null ? null : { plan, tier };
}
function findingsFromView(view, url) {
  const rows = view.findings;
  const lockedOrdinal = /* @__PURE__ */ new Map();
  const raw = [];
  for (const r of rows) {
    if (!isObj3(r)) continue;
    const severity = normalizeSeverity(r.severity);
    const level = levelOf(r.level);
    if (r.locked === true) {
      const n = (lockedOrdinal.get(severity) ?? 0) + 1;
      lockedOrdinal.set(severity, n);
      const kind2 = r.advisory === true ? "advisory" : "violation";
      raw.push({ base: lockedFingerprint(severity, n, url), locked: true, severity, rule: "", criterion: "", selector: "", message: "", url, kind: kind2, ...level ? { level } : {} });
      continue;
    }
    const rule = str(r.rule) || str(r.ruleId) || str(r.criterion) || "unknown_rule";
    const selector = str(r.selector);
    const kind = r.kind === "review" || r.kind === "advisory" ? r.kind : "violation";
    const confidence = str(r.confidence);
    raw.push({ base: openFingerprint(rule, selector, url), locked: false, severity, rule, criterion: str(r.criterion), selector, message: str(r.message), url, kind, ...level ? { level } : {}, ...confidence ? { confidence } : {} });
  }
  const fps = disambiguate(raw.map((r) => r.base));
  return raw.map(({ base: _b, ...f }, i) => ({ ...f, fp: fps[i] }));
}
function findingsFromSarif(sarif, url) {
  const raw = [];
  for (const run of sarif.runs ?? []) {
    for (const r of run.results ?? []) {
      if (!isObj3(r)) continue;
      const props = isObj3(r.properties) ? r.properties : {};
      const loc = Array.isArray(r.locations) && isObj3(r.locations[0]) ? r.locations[0] : {};
      const logical = Array.isArray(loc.logicalLocations) && isObj3(loc.logicalLocations[0]) ? loc.logicalLocations[0] : {};
      const locProps = isObj3(loc.properties) ? loc.properties : {};
      const phys = isObj3(loc.physicalLocation) ? loc.physicalLocation : {};
      const art = isObj3(phys.artifactLocation) ? phys.artifactLocation : {};
      const pageUrl = str(art.uri) || url;
      const selector = str(logical.fullyQualifiedName) || str(logical.name) || str(locProps.selector);
      const rule = str(r.ruleId) || str(props.criterion) || "unknown_rule";
      const severity = normalizeSeverity(props.severity, r.level);
      const message = isObj3(r.message) ? str(r.message.text) : "";
      const conf = str(props.confidence);
      const kind = props.issueKind === "advisory" ? "advisory" : conf === "manual" || props.issueKind === "review" ? "review" : "violation";
      const level = levelOf(props.level);
      raw.push({ base: openFingerprint(rule, selector, pageUrl), locked: false, severity, rule, criterion: str(props.criterion), selector, message, url: pageUrl, kind, ...level ? { level } : {}, ...conf ? { confidence: conf } : {} });
    }
  }
  const fps = disambiguate(raw.map((r) => r.base));
  return raw.map(({ base: _b, ...f }, i) => ({ ...f, fp: fps[i] }));
}
function tally(findings) {
  const c = emptyCounts();
  for (const f of findings) c[f.severity] += 1;
  return c;
}
function severityCountsOf(src) {
  const c = emptyCounts();
  for (const [k, v] of Object.entries(src)) c[normalizeSeverity(k)] += count(v);
  return c;
}
function countsFromEnvelope(data, gate = false) {
  const c = emptyCounts();
  const all = isObj3(data.all_by_severity) && Object.keys(data.all_by_severity).length ? data.all_by_severity : null;
  const gateCounts2 = isObj3(data.by_severity) && Object.keys(data.by_severity).length ? data.by_severity : null;
  const src = gate ? gateCounts2 ?? all : all ?? gateCounts2;
  if (src) {
    for (const [k, v] of Object.entries(src)) c[normalizeSeverity(k)] += count(v);
    return c;
  }
  c.critical = count(data.critical_count);
  return c;
}
function normalizeScan(url, data) {
  if (!isObj3(data)) return failedPage(url, "Empty response");
  const view = toolView(data);
  const score2 = normalizeScore2(data.score) ?? (view ? normalizeScore2(view.score) : null);
  const plan = planOf(view);
  const serverPassed = typeof data.passed === "boolean" ? data.passed : void 0;
  const scanFailed = data.success === false || score2 === null;
  const base = { url, ok: !scanFailed, score: score2, plan, ...serverPassed === void 0 ? {} : { serverPassed } };
  const error = scanFailed ? str(data.summary) || "No score: the page could not be measured" : void 0;
  if (view) {
    const findings = findingsFromView(view, url);
    const lock = isObj3(view.lock) ? view.lock : {};
    const lockedCount = typeof lock.lockedCount === "number" ? count(lock.lockedCount) : findings.filter((f) => f.locked).length;
    const t = tally(findings);
    const counts = isObj3(view.counts) ? view.counts : {};
    const advisoryCount = typeof counts.bestPracticeIssueCount === "number" ? count(counts.bestPracticeIssueCount) : findings.filter((f) => f.kind === "advisory").length;
    const listedWcag = findings.filter((f) => f.kind !== "advisory").length;
    const total2 = (
      // Sunucunun sayısı esastır: kilitli satırda öneri işareti olmayabilir, listeden saymak sayıyı şişirirdi.
      typeof counts.wcagIssueCount === "number" ? count(counts.wcagIssueCount) : typeof counts.issueCount === "number" ? Math.max(0, count(counts.issueCount) - advisoryCount) : listedWcag
    );
    const wcag = isObj3(counts.wcagBySeverity) ? severityCountsOf(counts.wcagBySeverity) : tally(findings.filter((f) => f.kind !== "advisory"));
    const gateTally = readGateTally(view.gate) ?? readGateTally(data.gate);
    const truncated = isObj3(view.truncated) ? count(view.truncated.findings) : 0;
    return {
      ...base,
      findings,
      source: "report",
      bySeverity: wcag,
      gateBySeverity: t,
      total: total2,
      lockedCount,
      advisoryCount,
      ...gateTally ? { gateTally } : {},
      ...truncated > 0 ? { notListed: truncated } : {},
      ...error ? { error } : {}
    };
  }
  if (isObj3(data.sarif) && Array.isArray(data.sarif.runs)) {
    const findings = findingsFromSarif(data.sarif, url);
    const total2 = typeof data.total_violations === "number" ? Math.max(count(data.total_violations), findings.length) : findings.length;
    const t = tally(findings);
    return { ...base, findings, source: "sarif", bySeverity: t, gateBySeverity: t, total: total2, lockedCount: 0, ...error ? { error } : {} };
  }
  const bySeverity2 = countsFromEnvelope(data);
  const summed = Object.values(bySeverity2).reduce((a, b) => a + b, 0);
  const total = typeof data.total_violations === "number" ? count(data.total_violations) : Math.max(summed, count(data.violations_count));
  return { ...base, findings: [], source: total > 0 ? "counts" : "none", bySeverity: bySeverity2, gateBySeverity: countsFromEnvelope(data, true), total, lockedCount: 0, ...error ? { error } : {} };
}
function failedPage(url, error) {
  return { url, ok: false, score: null, findings: [], source: "none", bySeverity: emptyCounts(), gateBySeverity: emptyCounts(), total: 0, lockedCount: 0, plan: null, error };
}
function severityCells(p) {
  const sum = SEVERITIES.reduce((n, s) => n + p.bySeverity[s], 0);
  const unknown = !p.ok || p.total > 0 && sum === 0;
  return SEVERITIES.map((s) => unknown ? "\u2014" : String(p.bySeverity[s]));
}

// ../mcp-server/src/advanced/snapshot.ts
var BASELINE_SCHEMA = "accessfy-baseline/1";
var RUN_SCHEMA = "accessfy-run/1";
var cmp = (a, b) => a < b ? -1 : a > b ? 1 : 0;
function snapshotOf(pages, opts = {}) {
  const out = { pages: [], findings: [] };
  for (const p of pages) {
    if (!p.ok) continue;
    const path = pagePath(p.url);
    out.pages.push({
      path,
      score: p.score,
      lockedCount: p.lockedCount,
      comparable: p.source === "report" || p.source === "sarif" || p.source === "none",
      ...p.notListed && p.notListed > 0 ? { notListed: p.notListed } : {}
    });
    for (const f of p.findings) if (f.ignored !== true) out.findings.push(snapshotFinding(f, path, opts.details === true));
  }
  return out;
}
function snapshotFinding(f, path, details) {
  const base = { fp: f.fp, path, severity: f.severity, locked: f.locked, rule: f.rule };
  return details && !f.locked ? { ...base, selector: f.selector, message: f.message, criterion: f.criterion } : base;
}
function buildBaseline(pages) {
  const s = snapshotOf(pages);
  return {
    schema: BASELINE_SCHEMA,
    fingerprint: "afy-fp/1",
    pages: [...s.pages].sort((a, b) => cmp(a.path, b.path)),
    findings: [...s.findings].sort((a, b) => cmp(a.path, b.path) || cmp(a.fp, b.fp))
  };
}
function serializeBaseline(b) {
  return JSON.stringify(b, null, 2) + "\n";
}
var SnapshotFormatError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "SnapshotFormatError";
  }
};
var isObj4 = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
function readPages(v) {
  if (!Array.isArray(v)) throw new SnapshotFormatError("pages must be an array");
  return v.map((p, i) => {
    if (!isObj4(p) || typeof p.path !== "string") throw new SnapshotFormatError(`pages[${i}].path missing`);
    const score2 = typeof p.score === "number" && Number.isFinite(p.score) ? p.score : null;
    const lockedCount = typeof p.lockedCount === "number" && p.lockedCount > 0 ? Math.floor(p.lockedCount) : 0;
    const notListed = typeof p.notListed === "number" && Number.isFinite(p.notListed) && p.notListed > 0 ? Math.floor(p.notListed) : 0;
    return { path: p.path, score: score2, lockedCount, comparable: p.comparable !== false, ...notListed > 0 ? { notListed } : {} };
  });
}
function readFindings(v) {
  if (!Array.isArray(v)) throw new SnapshotFormatError("findings must be an array");
  return v.map((f, i) => {
    if (!isObj4(f) || typeof f.fp !== "string" || !/^[a-f0-9]{64}(?:#\d+)?$/.test(f.fp)) throw new SnapshotFormatError(`findings[${i}].fp invalid`);
    if (typeof f.path !== "string") throw new SnapshotFormatError(`findings[${i}].path missing`);
    if (!isSeverity(f.severity)) throw new SnapshotFormatError(`findings[${i}].severity invalid`);
    const out = { fp: f.fp, path: f.path, severity: f.severity, locked: f.locked === true, rule: typeof f.rule === "string" ? f.rule : "" };
    if (typeof f.selector === "string") out.selector = f.selector;
    if (typeof f.message === "string") out.message = f.message;
    if (typeof f.criterion === "string") out.criterion = f.criterion;
    return out;
  });
}
function parseSnapshot(text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new SnapshotFormatError("not valid JSON");
  }
  if (!isObj4(parsed)) throw new SnapshotFormatError("not a JSON object");
  if (parsed.schema === BASELINE_SCHEMA) {
    if (parsed.fingerprint !== void 0 && parsed.fingerprint !== "afy-fp/1") throw new SnapshotFormatError(`unsupported fingerprint version ${String(parsed.fingerprint)}`);
    return { pages: readPages(parsed.pages), findings: readFindings(parsed.findings) };
  }
  if (parsed.schema === RUN_SCHEMA && isObj4(parsed.snapshot)) {
    const s = parsed.snapshot;
    return { pages: readPages(s.pages), findings: readFindings(s.findings) };
  }
  throw new SnapshotFormatError(`unknown schema (expected ${BASELINE_SCHEMA} or ${RUN_SCHEMA})`);
}

// ../mcp-server/src/advanced/term.ts
var wrap = (on, open, close) => (s) => on ? `\x1B[${open}m${s}\x1B[${close}m` : s;
function makeStyle(color) {
  return {
    color,
    bold: wrap(color, "1", "22"),
    dim: wrap(color, "2", "22"),
    red: wrap(color, "31", "39"),
    yellow: wrap(color, "33", "39"),
    green: wrap(color, "32", "39"),
    cyan: wrap(color, "36", "39"),
    magenta: wrap(color, "35", "39"),
    gray: wrap(color, "90", "39")
  };
}
var ANSI_RE = /\u001b\[[0-9;]*m/g;
function stripAnsi(s) {
  return s.replace(ANSI_RE, "");
}
function visibleWidth(s) {
  let w = 0;
  for (const ch of stripAnsi(s)) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp >= 768 && cp <= 879 || cp === 8205 || cp >= 65024 && cp <= 65039) continue;
    w += cp >= 4352 && cp <= 4447 || cp >= 11904 && cp <= 42191 || cp >= 44032 && cp <= 55203 || cp >= 63744 && cp <= 64255 || cp >= 65280 && cp <= 65376 || cp >= 127744 && cp <= 129791 ? 2 : 1;
  }
  return w;
}
function sanitize(s) {
  return String(s ?? "").replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, "").replace(/\n/g, " ");
}
function truncate(s, max) {
  if (visibleWidth(s) <= max) return s;
  let out = "";
  for (const ch of s) {
    if (visibleWidth(out + ch) > max - 1) break;
    out += ch;
  }
  return `${out}\u2026`;
}
function scoreColor(style, score2) {
  return score2 >= 90 ? style.green : score2 >= 50 ? style.yellow : style.red;
}
function scoreBar(style, score2, width = 24) {
  if (score2 === null) return style.color ? style.gray("\u2591".repeat(width)) : `[${"-".repeat(width)}]`;
  const filled = Math.max(0, Math.min(width, Math.round(score2 / 100 * width)));
  if (!style.color) return `[${"#".repeat(filled)}${"-".repeat(width - filled)}]`;
  return scoreColor(style, score2)("\u2588".repeat(filled)) + style.gray("\u2591".repeat(width - filled));
}
var BADGE_SGR = { critical: "1;97;41", serious: "1;30;43", moderate: "30;46", minor: "30;47" };
function severityBadge(style, sev, label, width = 8) {
  const text = label === label.toLowerCase() ? label.toUpperCase() : label;
  if (!style.color) return `[${text}]`.padEnd(width + 2);
  const padded = ` ${text}`.padEnd(width + 1) + " ";
  return `\x1B[${BADGE_SGR[sev]}m${padded}\x1B[0m`;
}
function table(style, rows, align = [], gap = 2) {
  if (!rows.length) return "";
  const cols = Math.max(...rows.map((r) => r.length));
  const widths = Array.from({ length: cols }, (_, c) => Math.max(...rows.map((r) => visibleWidth(r[c] ?? ""))));
  const pad = (cell3, c) => {
    const fill2 = " ".repeat(Math.max(0, (widths[c] ?? 0) - visibleWidth(cell3)));
    return align[c] === "right" ? fill2 + cell3 : cell3 + fill2;
  };
  const line = (r) => r.map((cell3, c) => pad(cell3 ?? "", c)).join(" ".repeat(gap)).replace(/\s+$/, "");
  const [head2, ...body] = rows;
  const rule = widths.map((w) => (style.color ? "\u2500" : "-").repeat(w)).join(" ".repeat(gap));
  return [style.bold(line(head2 ?? [])), style.gray(rule), ...body.map(line)].join("\n");
}

// ../mcp-server/src/advanced/render.ts
var MAX_TERMINAL_ROWS = 15;
var icon = (style, glyph) => style.color ? `${glyph} ` : "";
function verdictTag(ctx, v, page2) {
  const { t, style } = ctx;
  if (!page2.ok) return style.bold(style.yellow(t.notScanned));
  if (!v) return "";
  return v.passed ? style.bold(style.green(`${icon(style, "\u2713")}${t.passed}`)) : style.bold(style.red(`${icon(style, "\u2717")}${t.failed}`));
}
function scoreText(ctx, score2) {
  if (score2 === null) return ctx.style.gray(ctx.t.noScore);
  return ctx.style.bold(scoreColor(ctx.style, score2)(fmtScore(score2, ctx.t.lang))) + ctx.style.gray("/100");
}
function findingsTable(ctx, findings, opts = {}) {
  const { t, style } = ctx;
  const width = ctx.columns ?? 100;
  const elemWidth = Math.max(16, width - 50);
  const visible = findings.filter((f) => f.ignored !== true);
  const isSuggestion = (f) => f.kind === "advisory";
  const section = (rowsIn) => {
    const open = rowsIn.filter((f) => !f.locked).sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
    const lockedBySev = /* @__PURE__ */ new Map();
    for (const f of rowsIn) if (f.locked) lockedBySev.set(f.severity, (lockedBySev.get(f.severity) ?? 0) + 1);
    if (open.length === 0 && lockedBySev.size === 0) return [];
    const shown = open.slice(0, MAX_TERMINAL_ROWS);
    const rows = [[t.colSeverity, t.colRule, t.colCriterion, t.colElement]];
    for (const f of shown) {
      const rule = sanitize(f.rule) + (f.kind === "review" ? style.yellow(` [${t.reviewTag}]`) : "");
      rows.push([severityBadge(style, f.severity, t.badge[f.severity]), rule, sanitize(f.criterion) || "\u2014", style.cyan(truncate(sanitize(f.selector) || "\u2014", elemWidth))]);
    }
    for (const sev of SEVERITIES) {
      const n = lockedBySev.get(sev);
      if (n) rows.push([severityBadge(style, sev, t.badge[sev]), style.gray(`${icon(style, "\u{1F512}")}${t.lockedRow} \xD7${n}`), style.gray("\u2014"), style.gray("\u2014")]);
    }
    const out = [table(style, rows)];
    if (open.length > shown.length) out.push(style.gray(t.moreRows(open.length - shown.length)));
    return out;
  };
  const lines = section(visible.filter((f) => !isSuggestion(f)));
  const suggestionRows = visible.filter(isSuggestion);
  const suggestions = section(suggestionRows);
  if (suggestions.length) {
    if (lines.length) lines.push("");
    lines.push(style.bold(t.suggestionsTitle(opts.suggestionCount ?? suggestionRows.length)));
    lines.push(...suggestions);
  }
  return lines.join("\n");
}
function severitySummary(ctx, page2) {
  const parts = SEVERITIES.filter((s) => page2.bySeverity[s] > 0).map((s) => {
    const label = `${page2.bySeverity[s]} ${ctx.t.severity[s]}`;
    return s === "critical" ? ctx.style.red(label) : s === "serious" ? ctx.style.yellow(label) : label;
  });
  if (page2.advisoryCount) parts.push(ctx.style.gray(ctx.t.advisories(page2.advisoryCount)));
  return parts.join(ctx.style.gray(" \xB7 "));
}
function renderPage(ctx, page2, verdict) {
  const { t, style } = ctx;
  const lines = [];
  lines.push(`${style.bold(sanitize(page2.url))}  ${verdictTag(ctx, verdict, page2)}`);
  if (!page2.ok) {
    lines.push(`  ${style.yellow(sanitize(page2.error ?? t.gateNoScore))}`);
    return lines.join("\n");
  }
  lines.push(`  ${t.score.padEnd(7)}${scoreBar(style, page2.score)}  ${scoreText(ctx, page2.score)}`);
  const sev = severitySummary(ctx, page2);
  lines.push(`  ${style.bold(t.findings(page2.total))}${sev ? `  ${sev}` : ""}${page2.lockedCount ? style.gray(`  \xB7  ${icon(style, "\u{1F512}")}${t.lockedShort(page2.lockedCount)}`) : ""}${page2.ignoredCount ? style.gray(`  \xB7  ${t.ignoredByConfig(page2.ignoredCount)}`) : ""}`);
  if (page2.findings.length) {
    lines.push("");
    lines.push(findingsTable(ctx, page2.findings, { suggestionCount: page2.advisoryCount }).split("\n").map((l) => `  ${l}`).join("\n"));
  }
  if (page2.lockedCount > 0) {
    lines.push("");
    lines.push(`  ${style.magenta(t.lockedNotice(page2.lockedCount, PRICING_URL2))}`);
  }
  if (verdict && !verdict.passed && verdict.reasons.length) {
    lines.push("");
    for (const r of verdict.reasons) lines.push(`  ${style.red(style.color ? "\u2717" : "-")} ${sanitize(r)}`);
  }
  return lines.join("\n");
}

// ../mcp-server/src/advanced/cli-run.ts
function runReportJson(pages, gate, gateOpts, extra) {
  return {
    schema: RUN_SCHEMA,
    passed: gate.passed,
    exitCode: gate.exitCode,
    // K1: tarama her zaman AAA; `gate.level` yalnız kapı düzeyidir.
    scanLevel: TOOL_SCAN_GATE_LEVEL,
    gateLabel: gateLevelLabel(gateOpts.level, "en"),
    gate: gateOpts,
    pages: pages.map((p, i) => ({
      url: p.url,
      ok: p.ok,
      score: p.score,
      // `total` = Chrome'un gösterdiği ihlal sayısı (wcagIssueCount; 11.12'den beri), öneriler hariç.
      total: p.total,
      // 12.12: Chrome uzantısının sayıları (ihlal = wcagIssueCount, iyileştirme önerileri ayrı); ek alan, mevcut alanlar değişmez.
      counts: { violations: p.total, suggestions: p.advisoryCount ?? 0 },
      lockedCount: p.lockedCount,
      bySeverity: p.bySeverity,
      findingsSource: p.source,
      verdict: gate.pages[i],
      ...p.error ? { error: p.error } : {},
      ignoredCount: p.ignoredCount ?? 0,
      findings: p.findings.map((f) => ({
        ...f.locked ? { fp: f.fp, locked: true, severity: f.severity } : { fp: f.fp, severity: f.severity, kind: f.kind, rule: f.rule, criterion: f.criterion, selector: f.selector, message: f.message },
        ...f.ignored ? { ignored: true } : {}
      }))
    })),
    notScanned: extra.notScanned,
    stoppedEarly: extra.stop,
    baseline: extra.diff ? {
      new: extra.diff.newFindings.length,
      fixed: extra.diff.fixedFindings.length,
      unchanged: extra.diff.persisting.length,
      // L5: kilitli ve listelenmemiş bulgular izle karşılaştırılmaz; kapıyı düşürmez.
      notCompared: extra.diff.uncomparable ?? 0,
      lockedMatching: "not-compared"
    } : null,
    snapshot: snapshotOf(pages, { details: true })
  };
}

// src/advanced/github.ts
var PR_COMMENT_MARKER = "<!-- accessfy-report -->";
var MAX_COMMENT_CHARS = 6e4;
var MAX_LIST_PAGES = 10;
var API_VERSION = "2022-11-28";
var MAX_RETRY_WAIT_MS2 = 6e4;
var GithubApiError = class extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
    this.name = "GithubApiError";
  }
};
function prNumberFromEvent(event) {
  const e = event;
  const n = e?.pull_request?.number ?? (e?.issue?.pull_request ? e.issue.number : void 0);
  return typeof n === "number" && Number.isInteger(n) && n > 0 ? n : null;
}
var FORK_SKIP_MESSAGE = "Skipped: pull requests from forks do not receive repository secrets, so `api-key` is empty and no accessibility check ran. This is not a failure. The check runs on pushes and on pull requests from branches of this repository. Do not switch to `pull_request_target` to get the secret: it would run the fork's code with your key.";
var FORK_PR_EVENTS = /* @__PURE__ */ new Set(["pull_request", "pull_request_review", "pull_request_review_comment"]);
function isForkPullRequest(eventName, event) {
  if (!eventName || !FORK_PR_EVENTS.has(eventName)) return false;
  const pr = event?.pull_request;
  const base = pr?.base?.repo?.full_name;
  if (typeof base !== "string" || base === "" || !pr?.head) return false;
  const head2 = pr.head.repo?.full_name;
  return typeof head2 !== "string" || head2.toLowerCase() !== base.toLowerCase();
}
function githubContextFrom(env, event, token) {
  const repo = env.GITHUB_REPOSITORY ?? "";
  const prNumber = prNumberFromEvent(event);
  if (!token || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo) || prNumber === null) return null;
  const apiUrl = (env.GITHUB_API_URL ?? "https://api.github.com").replace(/\/+$/, "");
  if (!/^https:\/\//.test(apiUrl)) return null;
  return { apiUrl, token, repo, prNumber };
}
function withMarker(body, marker = PR_COMMENT_MARKER) {
  const full = `${marker}
${body}`;
  if (full.length <= MAX_COMMENT_CHARS) return full;
  return `${full.slice(0, MAX_COMMENT_CHARS - 80)}

_\u2026truncated. See the job summary for the full report._`;
}
async function call(ctx, fetchImpl, method, path, body, sleep) {
  for (let attempt = 0; ; attempt++) {
    const res = await fetchImpl(`${ctx.apiUrl}${path}`, {
      method,
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${ctx.token}`,
        "X-GitHub-Api-Version": API_VERSION,
        "User-Agent": "accessfy-gh-action",
        ...body === void 0 ? {} : { "Content-Type": "application/json" }
      },
      ...body === void 0 ? {} : { body: JSON.stringify(body) },
      redirect: "error"
    });
    const ra = Number(res.headers.get("retry-after") ?? "");
    if ((res.status === 429 || res.status === 403) && attempt === 0 && Number.isFinite(ra) && ra > 0 && ra * 1e3 <= MAX_RETRY_WAIT_MS2) {
      await sleep(ra * 1e3);
      continue;
    }
    return res;
  }
}
function explain(status) {
  if (status === 401) return "GitHub did not accept the token, so no pull request comment was written. Pass `github-token: ${{ secrets.GITHUB_TOKEN }}`.";
  if (status === 403 || status === 404) {
    return "The GitHub token cannot write pull request comments. Add `permissions: pull-requests: write` to the job. Pull requests from forks get a read-only token, so no comment is written there.";
  }
  return "GitHub did not accept the pull request comment, so it was not written; the job summary still has the report. Re-run the job to try again.";
}
async function upsertPrComment(ctx, body, fetchImpl = fetch, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), marker = PR_COMMENT_MARKER) {
  const text = withMarker(body, marker);
  let existing = null;
  for (let page2 = 1; page2 <= MAX_LIST_PAGES && existing === null; page2++) {
    const res2 = await call(ctx, fetchImpl, "GET", `/repos/${ctx.repo}/issues/${ctx.prNumber}/comments?per_page=100&page=${page2}`, void 0, sleep);
    if (!res2.ok) throw new GithubApiError(res2.status, explain(res2.status));
    const list = await res2.json();
    if (!Array.isArray(list) || list.length === 0) break;
    const hit = list.find((c) => typeof c.body === "string" && c.body.includes(marker) && typeof c.id === "number");
    if (hit) existing = hit.id;
    if (list.length < 100) break;
  }
  const res = existing === null ? await call(ctx, fetchImpl, "POST", `/repos/${ctx.repo}/issues/${ctx.prNumber}/comments`, { body: text }, sleep) : await call(ctx, fetchImpl, "PATCH", `/repos/${ctx.repo}/issues/comments/${existing}`, { body: text }, sleep);
  if (!res.ok) throw new GithubApiError(res.status, explain(res.status));
  const json2 = await res.json().catch(() => ({}));
  return { action: existing === null ? "created" : "updated", url: typeof json2.html_url === "string" ? json2.html_url : null };
}

// src/advanced/action-text.ts
var plural2 = (n, one, many) => n === 1 ? one : many;
var ACTION_TEXT = {
  en: {
    lang: "en",
    /** Sayfa tablosundaki öneri sütunu: başlıktaki terimle aynı (G4-14). */
    colSuggestions: "Improvement suggestions",
    /** Ayrı öneri bölümünün başlığı (G4-3). */
    suggestionsTitle: "Improvement suggestions",
    suggestionsNote: "Best-practice checks. They are not WCAG violations and are not counted in the violations above.",
    /** İnceleme satırının etiketi (önem hücresinde). */
    needsReview: "needs review",
    reviewNote: 'Rows marked "needs review" are included in the violation count; a person should confirm them.',
    /** Ek açıklama / günlük satırı: ihlallerin kaçı inceleme ister. */
    reviewCount: (n) => `${n} ${plural2(n, "needs", "need")} review`,
    /** İşin son hata satırı (kapı kaldı). */
    gateFailed: (failed, total) => `Accessibility gate failed: ${failed}/${total} ${plural2(total, "URL", "URLs")}`,
    /** PR yorumundaki iş özeti bağlantısının metni (inceleme 5). */
    jobSummaryLink: "Job summary",
    /** İş özetindeki canlı izleme bağlantısının metni (inceleme 5). */
    liveLink: "Watch live"
  },
  tr: {
    lang: "tr",
    colSuggestions: "\u0130yile\u015Ftirme \xF6nerisi",
    suggestionsTitle: "\u0130yile\u015Ftirme \xF6nerileri",
    suggestionsNote: "En iyi uygulama denetimleri. WCAG ihlali de\u011Fildir ve yukar\u0131daki ihlal say\u0131s\u0131na girmez.",
    needsReview: "inceleme gerekli",
    reviewNote: '"\u0130nceleme gerekli" sat\u0131rlar\u0131 ihlal say\u0131s\u0131na dahildir; bir ki\u015Finin do\u011Frulamas\u0131 gerekir.',
    reviewCount: (n) => `${n} inceleme gerekli`,
    gateFailed: (failed, total) => `Eri\u015Filebilirlik kap\u0131s\u0131 kald\u0131: ${failed}/${total} URL`,
    jobSummaryLink: "\u0130\u015F \xF6zeti",
    liveLink: "Canl\u0131 izle"
  },
  nl: {
    lang: "nl",
    // Tek terim (inceleme 5 NL5-2): Chrome nl _locales, report-kit nl, VS Code nl ve ortak çekirdek "Verbeteraanbevelingen".
    colSuggestions: "Verbeteraanbevelingen",
    suggestionsTitle: "Verbeteraanbevelingen",
    // "overtreding": başlıktaki ortak çekirdek terimiyle aynı ("9 overtredingen").
    suggestionsNote: "Controles op goede praktijken. Dit zijn geen WCAG-overtredingen en ze tellen niet mee bij de overtredingen hierboven.",
    needsReview: "controle nodig",
    reviewNote: 'Rijen met "controle nodig" tellen mee als overtreding; een persoon moet ze bevestigen.',
    reviewCount: (n) => `${n} controle nodig`,
    gateFailed: (failed, total) => `Toegankelijkheidspoort niet gehaald: ${failed}/${total} ${plural2(total, "URL", "URL's")}`,
    // "jobsamenvatting": lib.ts nl annMore ile aynı terim.
    jobSummaryLink: "Jobsamenvatting",
    liveLink: "Live bekijken"
  }
};
function actionLangOf(raw) {
  const v = (raw ?? "").trim().toLowerCase();
  return v === "tr" || v === "nl" ? v : "en";
}
function actionText(lang) {
  return ACTION_TEXT[actionLangOf(lang)];
}

// src/advanced/report.ts
var ARTIFACT_DIR = "accessfy-report";
var ARTIFACT_FILES = {
  report: "accessfy-report.json",
  summary: "accessfy-summary.md",
  prComment: "accessfy-pr-comment.md",
  baseline: "accessfy-baseline.json"
};
var MAX_SUMMARY_ROWS = 10;
var MAX_SUMMARY_BYTES2 = 9e5;
function safeLinkTarget(raw) {
  if (!raw) return void 0;
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:" && u.protocol !== "http:") return void 0;
    if (u.username || u.password) return void 0;
    return u.href.replace(/\(/g, "%28").replace(/\)/g, "%29").replace(/</g, "%3C").replace(/>/g, "%3E");
  } catch {
    return void 0;
  }
}
function pathOf(url) {
  try {
    return new URL(url).pathname;
  } catch {
    return url;
  }
}
function verdictIcon(passed) {
  return passed ? "\u2705" : "\u274C";
}
function gateLine(t, o, hasBaseline) {
  const parts = [`WCAG 2.2 ${o.level}`, `${t.score} \u2265 ${o.minScore}`];
  if (o.failOn !== "none") parts.push(`${t.severity[o.failOn]}+`);
  if (o.onlyNew && hasBaseline) parts.push(t.newLabel.toLowerCase());
  return parts.join(" \xB7 ");
}
function pagesTable(t, a, pages, gate) {
  const head2 = `| ${t.colPage} | ${t.score} | ${t.colResult} | ${SEVERITIES.map((s) => t.severity[s]).join(" | ")} | ${a.colSuggestions} | ${t.colLocked} |`;
  const lines = [head2, "| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |"];
  pages.forEach((p, i) => {
    const v = gate.pages[i];
    const result = !p.ok ? `\u26A0\uFE0F ${t.notScanned}` : v?.passed ? `\u2705 ${t.passed}` : `\u274C ${t.failed}`;
    lines.push(`| ${mdEscape2(p.url)} | ${p.ok ? fmtScore(p.score, a.lang) : "\u2014"} | ${result} | ${severityCells(p).join(" | ")} | ${p.ok ? p.advisoryCount ?? 0 : "\u2014"} | ${p.lockedCount} |`);
  });
  return lines;
}
function topFindings(pages, max = MAX_SUMMARY_ROWS, section) {
  const inSection = (f) => section === void 0 || (section === "suggestions" ? f.kind === "advisory" : f.kind !== "advisory");
  const all = pages.flatMap((p) => p.findings.filter((f) => !f.locked && f.ignored !== true && inSection(f)));
  const sorted = [...all].sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
  return { rows: sorted.slice(0, max), total: all.length };
}
function severityCell(t, a, f) {
  return f.kind === "review" ? `${t.severity[f.severity]} \xB7 ${a.needsReview}` : t.severity[f.severity];
}
function findingsTable2(t, a, pages, section) {
  const { rows, total } = topFindings(pages, MAX_SUMMARY_ROWS, section);
  if (!rows.length) return [];
  const out = [`| ${t.colSeverity} | ${t.colRule} | ${t.colCriterion} | ${t.colPage} | ${t.colElement} |`, "| --- | --- | --- | --- | --- |"];
  for (const f of rows) out.push(`| ${severityCell(t, a, f)} | ${mdEscape2(f.rule)} | ${mdEscape2(f.criterion) || "\u2014"} | ${mdEscape2(pathOf(f.url))} | ${mdCode(f.selector)} |`);
  if (total > rows.length) out.push("", `_${t.showing(rows.length, total)}_`);
  if (section === "violations" && rows.some((f) => f.kind === "review")) out.push("", `_${a.reviewNote}_`);
  return out;
}
function findingSections(t, a, pages, h) {
  const ok = pages.filter((p) => p.ok);
  const total = ok.reduce((n, p) => n + p.total, 0);
  const adv = ok.reduce((n, p) => n + (p.advisoryCount ?? 0), 0);
  const vt = findingsTable2(t, a, pages, "violations");
  const st = findingsTable2(t, a, pages, "suggestions");
  if (!vt.length && !st.length) return [];
  const out = ["", `${h} ${t.findings(total)}${adv > 0 ? ` \xB7 ${t.advisories(adv)}` : ""}`];
  if (vt.length) out.push("", ...vt);
  if (st.length) out.push("", `${h} ${a.suggestionsTitle}`, "", `_${a.suggestionsNote}_`, "", ...st);
  return out;
}
function lockedTotal(pages) {
  return pages.reduce((n, p) => n + p.lockedCount, 0);
}
function ignoredTotal(pages) {
  return pages.reduce((n, p) => n + (p.ignoredCount ?? 0), 0);
}
function capBytes(md) {
  if (Buffer.byteLength(md, "utf8") <= MAX_SUMMARY_BYTES2) return md;
  let cut = md.slice(0, MAX_SUMMARY_BYTES2);
  while (Buffer.byteLength(cut, "utf8") > MAX_SUMMARY_BYTES2 - 200) cut = cut.slice(0, -1e3);
  return `${cut}

_\u2026truncated._`;
}
function pageResultLine(t, p, a = actionText(t.lang)) {
  if (!p.ok) return p.error ?? "";
  const parts = [`${t.score} ${fmtScore(p.score, a.lang)}/100`];
  const cells = severityCells(p);
  const breakdown = cells.includes("\u2014") ? [] : SEVERITIES.map((s, i) => ({ n: Number(cells[i]), label: t.severity[s] })).filter((c) => c.n > 0).map((c) => `${c.n} ${c.label}`);
  parts.push(`${t.findings(p.total)}${breakdown.length ? ` (${breakdown.join(", ")})` : ""}`);
  const review = p.findings.filter((f) => !f.locked && f.ignored !== true && f.kind === "review").length;
  if (review > 0) parts.push(a.reviewCount(review));
  if ((p.advisoryCount ?? 0) > 0) parts.push(t.advisories(p.advisoryCount ?? 0));
  if (p.lockedCount > 0) parts.push(t.lockedShort(p.lockedCount));
  return parts.join(" \xB7 ");
}
function buildStepSummary(r) {
  const { t } = r;
  const a = r.a ?? actionText(t.lang);
  const lines = [];
  lines.push(`## ${verdictIcon(r.gate.passed)} ${t.reportTitle}`);
  lines.push("");
  lines.push(`**${t.gateTitle}:** ${gateLine(t, r.gateOpts, r.diff !== null)} \u2014 **${r.gate.passed ? t.gatePassed : t.gateFailed}**${safeLinkTarget(r.watchUrl) ? ` \xB7 [${mdEscape2(a.liveLink)}](${safeLinkTarget(r.watchUrl)})` : ""}`);
  lines.push("");
  lines.push(...pagesTable(t, a, r.pages, r.gate));
  const reasons = r.gate.pages.filter((v) => !v.passed && v.reasons.length);
  if (reasons.length) {
    lines.push("");
    for (const v of reasons) lines.push(`- ${mdEscape2(v.url)}: ${v.reasons.map(mdEscape2).join("; ")}`);
  }
  if (r.diff) {
    lines.push("", `### ${t.baselineTitle}`, "");
    lines.push(diffMarkdown(t, r.diff));
    if (r.pages.some((p) => p.lockedCount > 0)) lines.push("", `_${t.baselineLockedNote}_`);
  } else {
    lines.push(...findingSections(t, a, r.pages, "###"));
  }
  const locked = lockedTotal(r.pages);
  if (locked > 0 && !r.diff) lines.push("", `\u{1F512} ${t.lockedNotice(locked, PRICING_URL2)}`);
  const ignored = ignoredTotal(r.pages);
  if (ignored > 0) lines.push("", `_${t.ignoredByConfig(ignored)}_`);
  if (r.stopMessage) lines.push("", `> \u26A0\uFE0F ${mdEscape2(r.stopMessage)}`);
  if (r.notScanned.length) lines.push("", `_${t.notScannedCount(r.notScanned.length)}_`);
  if (r.sarifNote) lines.push("", `> ${mdEscape2(r.sarifNote)}`);
  if (r.artifactPaths.length || r.sarifFile) {
    const files = r.artifactPaths.map((f) => `\`${f.replace(/`/g, "'")}\``).join(" \xB7 ");
    const sarif = r.sarifFile ? `${t.sarifNote}: \`${r.sarifFile.replace(/`/g, "'")}\`` : "";
    lines.push("", `**${t.artifactsTitle}:** ${[files, sarif].filter(Boolean).join(" \xB7 ")}`);
  }
  lines.push("", `_${t.footer}_`);
  return capBytes(lines.join("\n"));
}
function buildPrCommentBody(r) {
  const { t } = r;
  const a = r.a ?? actionText(t.lang);
  const scanned = r.pages.filter((p) => p.ok);
  const lowest = scanned.length ? Math.min(...scanned.map((p) => p.score)) : null;
  const lines = [`### ${verdictIcon(r.gate.passed)} ${t.reportTitle}`, ""];
  if (r.diff) {
    lines.push(diffMarkdown(t, r.diff));
  } else {
    lines.push(`**${t.scoreLine}:** ${fmtScore(lowest, a.lang)} \xB7 ${t.runSummary(scanned.length, fmtScore(lowest, a.lang))}`);
    lines.push(...findingSections(t, a, r.pages, "####"));
    const locked = lockedTotal(r.pages);
    if (locked > 0) lines.push("", `\u{1F512} **${t.lockedShort(locked)}** \u2014 [${PRICING_URL2.replace(/^https:\/\//, "")}](${PRICING_URL2})`);
  }
  const failed = r.gate.pages.filter((v) => !v.passed && v.reasons.length);
  if (failed.length) {
    lines.push("", `**${t.gateTitle}:** ${t.gateFailed}`);
    for (const v of failed.slice(0, MAX_SUMMARY_ROWS)) lines.push(`- ${mdEscape2(pathOf(v.url))}: ${v.reasons.map(mdEscape2).join("; ")}`);
  }
  const ignored = ignoredTotal(r.pages);
  if (ignored > 0) lines.push("", `_${t.ignoredByConfig(ignored)}_`);
  if (r.stopMessage) lines.push("", `> \u26A0\uFE0F ${mdEscape2(r.stopMessage)}`);
  lines.push("", `<sub>${safeLinkTarget(r.runUrl) ? `[${mdEscape2(a.jobSummaryLink)}](${safeLinkTarget(r.runUrl)}) \xB7 ` : ""}${mdEscape2(t.footer)}</sub>`);
  return lines.join("\n");
}

// src/advanced/safe-fs.ts
import { constants, promises as fs } from "node:fs";
import { basename, dirname as dirname2, extname, isAbsolute, join as join2, relative, resolve, sep } from "node:path";
var MAX_WORKSPACE_READ_BYTES = 50 * 1024 * 1024;
var WorkspacePathError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "WorkspacePathError";
  }
};
function outside(p) {
  return new WorkspacePathError(`path must stay inside the workspace: ${p} (symbolic links that point outside the workspace are not followed)`);
}
var DOT_PATH_MESSAGE = "Accessfy does not write to files or folders whose name starts with a dot (such as .git, .github or .env). Choose a normal folder, for example accessfy-reports/.";
function assertNoDotComponent(root, abs) {
  const rel = relative(root, abs);
  if (rel === "") return;
  if (rel.split(sep).some((c) => c.startsWith("."))) throw new WorkspacePathError(DOT_PATH_MESSAGE);
}
function assertNoDotPath(root, p) {
  assertNoDotComponent(root, resolve(root, p));
}
function assertBaselineFileName(p, shown = p) {
  if (extname(p).toLowerCase() !== ".json") {
    throw new WorkspacePathError(`The baseline file must be a .json file inside the workspace: ${shown}. Choose a name such as accessfy-baseline.json.`);
  }
}
function assertBaselineTarget(root, p) {
  const abs = resolve(root, p);
  if (!isInside(root, abs) || abs === root) throw outside(p);
  assertNoDotComponent(root, abs);
  assertBaselineFileName(p, relative(root, abs).split(sep).join("/"));
}
function isInside(root, p) {
  if (p === root) return true;
  const rel = relative(root, p);
  return rel !== "" && !isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${sep}`);
}
async function workspaceRoot(cwd) {
  return fs.realpath(cwd);
}
async function lstatOrNull(p) {
  return fs.lstat(p).catch(() => null);
}
async function assertNearestExistingInside(root, abs, shown) {
  let probe = abs;
  for (; ; ) {
    if (await lstatOrNull(probe)) break;
    const up = dirname2(probe);
    if (up === probe) break;
    probe = up;
  }
  const real = await fs.realpath(probe).catch(() => null);
  if (!real || !isInside(root, real)) throw outside(shown);
  return join2(real, relative(probe, abs));
}
async function readWorkspaceFile(root, p) {
  const abs = resolve(root, p);
  if (!isInside(root, abs)) throw outside(p);
  let real;
  try {
    real = await fs.realpath(abs);
  } catch (err) {
    const code = err.code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      await assertNearestExistingInside(root, abs, p);
      return null;
    }
    throw err;
  }
  if (!isInside(root, real)) throw outside(p);
  const fh = await fs.open(real, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const st = await fh.stat();
    if (!st.isFile()) throw new WorkspacePathError(`not a file: ${p}`);
    if (st.size > MAX_WORKSPACE_READ_BYTES) throw new WorkspacePathError(`file is larger than 50 MB: ${p}`);
    return await fh.readFile("utf8");
  } finally {
    await fh.close();
  }
}
async function mkdirInWorkspace(root, dir) {
  const abs = resolve(root, dir);
  if (!isInside(root, abs)) throw outside(dir);
  assertNoDotComponent(root, abs);
  assertNoDotComponent(root, await assertNearestExistingInside(root, abs, dir));
  await fs.mkdir(abs, { recursive: true });
  const real = await fs.realpath(abs);
  if (!isInside(root, real)) throw outside(dir);
  assertNoDotComponent(root, real);
  const st = await fs.stat(real);
  if (!st.isDirectory()) throw new WorkspacePathError(`not a folder: ${dir}`);
  return real;
}
async function writeWorkspaceFile(root, p, data) {
  const abs = resolve(root, p);
  if (!isInside(root, abs) || abs === root) throw outside(p);
  assertNoDotComponent(root, abs);
  const realParent = await fs.realpath(dirname2(abs)).catch(() => null);
  if (!realParent || !isInside(root, realParent)) throw outside(p);
  const final = join2(realParent, basename(abs));
  assertNoDotComponent(root, final);
  const st = await lstatOrNull(final);
  if (st?.isSymbolicLink()) throw new WorkspacePathError(`the file is a symbolic link and is not written through: ${p}`);
  if (st && !st.isFile()) throw new WorkspacePathError(`not a file: ${p}`);
  const fh = await fs.open(final, constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | (constants.O_NOFOLLOW ?? 0), 420);
  try {
    await fh.writeFile(data);
  } finally {
    await fh.close();
  }
  return final;
}
function workspaceConfigReader(root) {
  return (path) => readWorkspaceFile(root, path);
}

// src/advanced/inputs.ts
var ACTION_MAX_PAGES = 1e3;
var ACTION_DEFAULT_MAX_PAGES = 50;
function bool(name, raw) {
  const v = raw.trim().toLowerCase();
  if (v === "true") return true;
  if (v === "false") return false;
  throw new Error(`Input \`${name}\` must be true or false (got "${raw}").`);
}
function readAdvancedInputs(input2) {
  const failOnRaw = input2("fail-on", "").trim();
  let failOn;
  if (failOnRaw) {
    const v = parseFailOn(failOnRaw);
    if (v === null) throw new Error(`Input \`fail-on\` must be critical, serious, moderate, minor or none (got "${failOnRaw}").`);
    failOn = v;
  }
  const minRaw = input2("min-score", "").trim();
  let minScore2;
  if (minRaw) {
    const n = Number(minRaw);
    if (!Number.isFinite(n) || n < 0 || n > 100) throw new Error(`Input \`min-score\` must be a number from 0 to 100 (got "${minRaw}").`);
    minScore2 = n;
  }
  const maxRaw = input2("max-pages", "").trim();
  let maxPages;
  if (maxRaw) {
    const n = Number(maxRaw);
    if (!Number.isInteger(n) || n < 1 || n > ACTION_MAX_PAGES) throw new Error(`Input \`max-pages\` must be a whole number from 1 to ${ACTION_MAX_PAGES} (got "${maxRaw}").`);
    maxPages = n;
  }
  const concRaw = input2("concurrency", "3").trim() || "3";
  const concurrency = Number(concRaw);
  if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 10) throw new Error(`Input \`concurrency\` must be a whole number from 1 to 10 (got "${concRaw}").`);
  const langRaw = input2("lang", "").trim().toLowerCase();
  if (langRaw && langRaw !== "en" && langRaw !== "tr" && langRaw !== "nl") throw new Error(`Input \`lang\` must be en, tr or nl (got "${langRaw}").`);
  const out = {
    failOn,
    minScore: minScore2,
    baseline: input2("baseline", "").trim() || void 0,
    onlyNew: bool("only-new", input2("only-new", "false") || "false"),
    updateBaseline: bool("update-baseline", input2("update-baseline", "false") || "false"),
    sitemap: input2("sitemap", "").trim() || void 0,
    maxPages,
    concurrency,
    commentOnPr: bool("comment-on-pr", input2("comment-on-pr", "false") || "false"),
    summary: bool("summary", input2("summary", "true") || "true"),
    githubToken: input2("github-token", "").trim() || void 0,
    lang: langRaw || void 0,
    config: input2("config", "").trim() || void 0,
    report: input2("report", "").trim() || void 0,
    reportDir: input2("report-dir", "").trim() || void 0
  };
  return out;
}
function advancedGateActive(i, configActive) {
  return configActive || i.failOn !== void 0 || i.minScore !== void 0 || i.baseline !== void 0 || i.onlyNew || i.updateBaseline || i.sitemap !== void 0;
}

// src/advanced/run.ts
import { posix, resolve as resolve2, relative as relative2, isAbsolute as isAbsolute2, sep as sep2 } from "node:path";
async function collectActionUrls(listed, inputs, config, t, fetcher) {
  const c = config?.config;
  const notes = [];
  let maxPages = inputs.maxPages ?? c?.maxPages ?? ACTION_DEFAULT_MAX_PAGES;
  if (inputs.maxPages === void 0 && c?.maxPages !== void 0 && c.maxPages > ACTION_MAX_PAGES) {
    maxPages = ACTION_MAX_PAGES;
    notes.push(maxPagesCapNote(inputs.lang ?? t.lang, c.maxPages, config?.file ?? ".accessfyrc.json"));
  }
  const useConfigUrls = listed.length === 0 && inputs.sitemap === void 0;
  const list = [...listed, ...useConfigUrls ? c?.urls ?? [] : []];
  const sitemap = inputs.sitemap ?? (useConfigUrls ? c?.sitemap : void 0);
  if (sitemap) {
    let found;
    try {
      found = (await collectSitemapUrls(sitemap, fetcher)).urls;
    } catch (err) {
      throw new Error(t.sitemapError(err instanceof Error ? err.message : String(err)));
    }
    notes.push(t.sitemapFound(found.length, Math.min(found.length, Math.max(0, maxPages - list.length))));
    list.push(...found);
  }
  const unique = [...new Set(list)];
  if (unique.length > maxPages && !sitemap) notes.push(t.maxPagesCut(unique.length, maxPages).replace("--max-pages", "max-pages"));
  return { urls: unique.slice(0, maxPages), notes };
}
function maxPagesCapNote(lang, configured, file) {
  const name = file.split(/[\\/]/).pop() || file;
  const note = {
    en: `"maxPages": ${configured} in ${name} is above the action's limit; at most ${ACTION_MAX_PAGES} pages are scanned.`,
    tr: `${name} i\xE7indeki "maxPages": ${configured}, eylemin s\u0131n\u0131r\u0131n\u0131 a\u015F\u0131yor; en \xE7ok ${ACTION_MAX_PAGES} sayfa taran\u0131r.`,
    nl: `"maxPages": ${configured} in ${name} is hoger dan de limiet van de action; er worden maximaal ${ACTION_MAX_PAGES} pagina's gescand.`
  };
  return lang === "tr" || lang === "nl" ? note[lang] : note.en;
}
function throwPoolSignal(status, bodyText, retryAfter, message) {
  if (status !== 429 && status !== 401 && status !== 403) return;
  let code;
  try {
    const j = JSON.parse(bodyText);
    code = typeof j.code === "string" ? j.code : typeof j.error === "string" ? j.error : void 0;
  } catch {
  }
  if (status === 403 && code === void 0) return;
  const raSec = retryAfter !== null && /^\d{1,6}$/.test(retryAfter.trim()) ? Number(retryAfter.trim()) : null;
  throw classifyFailure({ status, code, retryAfterMs: raSec === null ? null : raSec * 1e3, message });
}
async function scanWithPool(urls, scanOne, t, opts) {
  const outcomes = urls.map(() => ({ status: "skipped" }));
  let stop = null;
  const first = await runPool([urls[0]], scanOne, { concurrency: 1, sleep: opts.sleep, onWait: opts.onWait });
  outcomes[0] = first.outcomes[0];
  if (first.stopped) stop = { reason: first.stopped.reason, message: first.stopped.error.message };
  const o0 = outcomes[0];
  if (!stop && urls.length > 1 && o0?.status === "done" && multiPageAllowed(pageOf(o0.value).plan) === false) stop = { reason: "multi_page", message: t.multiPagePlan };
  if (!stop && urls.length > 1) {
    const rest = await runPool(urls.slice(1), scanOne, { concurrency: opts.concurrency, sleep: opts.sleep, onWait: opts.onWait });
    rest.outcomes.forEach((o, i) => {
      outcomes[i + 1] = o;
    });
    if (rest.stopped) stop = { reason: rest.stopped.reason, message: rest.stopped.error.message };
  }
  const scans = [];
  const notScanned = [];
  urls.forEach((u, i) => {
    const o = outcomes[i];
    if (o.status === "done") scans.push(o.value);
    else if (o.status === "error" || o.status === "stopped" && i === 0) {
      const msg = o.error instanceof StopError ? stopText(t, o.error.reason, 0, o.error.message) : o.error.message;
      scans.push({ url: u, ok: false, score: null, passed: false, violations_count: 0, critical_count: 0, failed_criteria: [], summary: msg, error: msg });
    } else notScanned.push(u);
  });
  return { scans, notScanned, stop };
}
function pageOf(s) {
  if (!s.ok && (s.score === null || s.error)) return failedPage(s.url, s.error ?? s.summary ?? "");
  return normalizeScan(s.url, { ...s, success: s.ok });
}
function stopText(t, reason, scanned, raw) {
  switch (reason) {
    case "multi_page":
      return `${t.multiPagePlan}. ${t.multiPageStopped("https://accessfy.ai/pricing")}`;
    case "quota":
      return t.quotaStopped(scanned);
    case "plan":
      return t.ciPlanStopped("https://accessfy.ai/pricing");
    case "auth":
      return `${t.authStopped} ${raw}`.trim();
    case "run_pages":
      return raw.trim() !== "" ? raw : t.runPagesStopped("https://accessfy.ai/pricing");
  }
}
function insideWorkspace(cwd, p) {
  const abs = resolve2(cwd, p);
  const rel = relative2(cwd, abs);
  if (rel === "" || rel === ".." || rel.startsWith(`..${sep2}`) || isAbsolute2(rel)) throw new Error(`path must stay inside the workspace: ${p}`);
  return abs;
}
async function finishAdvanced(input2, deps) {
  const { t, inputs } = input2;
  const c = input2.config?.config;
  const gateOpts = {
    level: c?.level && !input2.levelExplicit ? c.level : input2.level,
    minScore: inputs.minScore ?? (input2.thresholdExplicit ? input2.threshold : c?.minScore ?? input2.threshold),
    failOn: inputs.failOn ?? (input2.failOnCriticalExplicit ? input2.failOnCritical ? "critical" : "none" : c?.failOn ?? (input2.failOnCritical ? "critical" : "none")),
    onlyNew: inputs.onlyNew && !inputs.updateBaseline
  };
  const ignore = c?.ignore ?? { rules: [], selectors: [], paths: [] };
  const pages = applyIgnore(input2.scans.map(pageOf), ignore);
  const baselinePath = inputs.baseline ?? c?.baseline;
  let baseline = null;
  if (baselinePath) {
    let text = null;
    try {
      text = await deps.readFile(insideWorkspace(deps.cwd, baselinePath));
    } catch (err) {
      if (!inputs.updateBaseline) throw new Error(err instanceof Error && /workspace/.test(err.message) ? err.message : t.baselineReadError(baselinePath));
    }
    if (text !== null) {
      try {
        baseline = parseSnapshot(text);
      } catch (err) {
        throw new Error(t.baselineInvalid(err instanceof SnapshotFormatError ? err.message : String(err)));
      }
    }
  } else if (inputs.onlyNew) {
    throw new Error('Input `only-new` needs `baseline` (or "baseline" in .accessfyrc.json).');
  }
  const diff = baseline ? diffSnapshots(baseline, snapshotOf(pages, { details: true })) : null;
  const stopped = input2.stop !== null && input2.notScanned.length > 0;
  let gate = evaluateGate(pages, gateOpts, t, { newFindings: diff?.newFindings ?? null, stoppedEarly: stopped });
  if (inputs.updateBaseline && gate.exitCode === 1) gate = { ...gate, passed: true, exitCode: 0 };
  const scannedCount = pages.filter((p) => p.ok).length;
  const stopMessage = input2.stop ? stopText(t, input2.stop.reason, scannedCount, input2.stop.message) : null;
  const reportDir = inputs.reportDir ?? ARTIFACT_DIR;
  const dir = insideWorkspace(deps.cwd, reportDir);
  await deps.mkdir(dir);
  const rel = (f) => posix.join(reportDir, f);
  const artifactPaths = [rel(ARTIFACT_FILES.report), rel(ARTIFACT_FILES.summary)];
  if (inputs.commentOnPr) artifactPaths.push(rel(ARTIFACT_FILES.prComment));
  if (inputs.updateBaseline) artifactPaths.push(rel(ARTIFACT_FILES.baseline));
  const runUrl = deps.env.GITHUB_SERVER_URL && deps.env.GITHUB_REPOSITORY && deps.env.GITHUB_RUN_ID ? `${deps.env.GITHUB_SERVER_URL}/${deps.env.GITHUB_REPOSITORY}/actions/runs/${deps.env.GITHUB_RUN_ID}` : void 0;
  const reportInput = {
    t,
    ...input2.a ? { a: input2.a } : {},
    pages,
    gate,
    gateOpts,
    diff,
    notScanned: input2.notScanned,
    stopMessage,
    sarifFile: input2.sarifFile,
    sarifNote: input2.sarifNote,
    artifactPaths,
    runUrl,
    watchUrl: input2.watchUrl
  };
  const summary = buildStepSummary(reportInput);
  const runJson = runReportJson(pages, gate, gateOpts, { notScanned: input2.notScanned, stop: input2.stop ? { reason: input2.stop.reason, message: stopMessage ?? input2.stop.message } : null, diff });
  await deps.writeFile(resolve2(dir, ARTIFACT_FILES.report), JSON.stringify(runJson, null, 2) + "\n");
  await deps.writeFile(resolve2(dir, ARTIFACT_FILES.summary), summary + "\n");
  if (inputs.updateBaseline) {
    const b = serializeBaseline(buildBaseline(pages));
    await deps.writeFile(resolve2(dir, ARTIFACT_FILES.baseline), b);
    let shown = rel(ARTIFACT_FILES.baseline);
    if (baselinePath) {
      const target = insideWorkspace(deps.cwd, baselinePath);
      shown = relative2(deps.cwd, target).split(sep2).join("/");
      assertBaselineFileName(baselinePath, shown);
      await deps.writeFile(target, b);
    }
    deps.info(t.baselineWritten(shown, buildBaseline(pages).findings.length));
  }
  if (inputs.summary && deps.appendSummary) await deps.appendSummary(summary + "\n");
  let comment = null;
  if (inputs.commentOnPr) {
    const body = buildPrCommentBody(reportInput);
    await deps.writeFile(resolve2(dir, ARTIFACT_FILES.prComment), body + "\n");
    const ctx = githubContextFrom(deps.env, deps.event, inputs.githubToken);
    if (!ctx) {
      deps.warn("`comment-on-pr` is on, but this run is not for a pull request (or `github-token` is empty): no comment written.");
    } else {
      try {
        comment = await upsertPrComment(ctx, body, deps.fetchImpl ?? fetch, deps.sleep);
      } catch (err) {
        deps.warn(err instanceof Error ? err.message : String(err));
      }
    }
  }
  const outputs = {
    "new-count": diff ? String(diff.newFindings.length) : "",
    "fixed-count": diff ? String(diff.fixedFindings.length) : "",
    "locked-count": String(pages.reduce((n, p) => n + p.lockedCount, 0)),
    "ignored-count": String(pages.reduce((n, p) => n + (p.ignoredCount ?? 0), 0)),
    "pages-scanned": String(scannedCount),
    "stopped-early": String(stopped),
    "exit-reason": ["passed", "gate-failed", "usage-error", "scan-error", "stopped-early"][gate.exitCode] ?? "",
    "report-dir": reportDir,
    "report-files": artifactPaths.join("\n"),
    "comment-url": comment?.url ?? ""
  };
  return { passed: gate.passed, gate, diff, pages, summary, outputs, comment };
}

// ../mcp-server/src/lang.ts
function normalizeUiLang(raw) {
  const v = String(raw ?? "").trim().toLowerCase();
  if (v === "" || v === "c" || v === "posix") return null;
  return v.startsWith("tr") ? "tr" : v.startsWith("nl") ? "nl" : "en";
}
function langFlag(argv) {
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--lang") return argv[i + 1];
    if (a.startsWith("--lang=")) return a.slice("--lang=".length);
  }
  return void 0;
}
function resolveUiLang(argv = process.argv.slice(2), env = process.env) {
  for (const c of [langFlag(argv), env.ACCESSFY_LANG, env.LC_ALL, env.LC_MESSAGES, env.LANG]) {
    const l = normalizeUiLang(c);
    if (l) return l;
  }
  return "en";
}
var current = null;
function uiLang() {
  if (current === null) current = resolveUiLang();
  return current;
}
function pushLang(l) {
  if (l === void 0) return () => {
  };
  const prev = current;
  current = normalizeUiLang(l);
  return () => {
    current = prev;
  };
}
function tr2(t) {
  const l = uiLang();
  return l === "tr" ? t.tr : l === "nl" ? t.nl ?? t.en : t.en;
}

// ../mcp-server/src/run-reports.ts
import { basename as basename3, extname as extname2, join as join4, resolve as resolve4 } from "node:path";

// ../mcp-server/src/local-files.ts
import { constants as constants2, promises as fs2 } from "node:fs";
import { basename as basename2, dirname as dirname3, isAbsolute as isAbsolute3, join as join3, relative as relative3, resolve as resolve3, sep as sep3 } from "node:path";
var MAX_LOCAL_READ_BYTES = 50 * 1024 * 1024;
var MAX_LOCAL_WRITE_BYTES = 64 * 1024 * 1024;
var LocalFileError = class extends Error {
  constructor(message, code) {
    super(message);
    this.code = code;
    this.name = "LocalFileError";
  }
};
async function workspaceRoot2(root = process.cwd()) {
  return fs2.realpath(root);
}
function inside(root, p) {
  if (p === root) return true;
  const rel = relative3(root, p);
  return rel !== "" && !rel.startsWith("..") && !isAbsolute3(rel) && !rel.split(sep3).includes("..");
}
function outsideError() {
  return new LocalFileError(
    tr2(
      { en: "The file must be inside the folder where Accessfy is running (the project folder). Move the file into the project, or start the tool from the folder that contains it.", tr: "Dosya Accessfy'\u0131n \xE7al\u0131\u015Ft\u0131\u011F\u0131 klas\xF6r\xFCn (proje klas\xF6r\xFC) i\xE7inde olmal\u0131. Dosyay\u0131 projeye ta\u015F\u0131y\u0131n ya da arac\u0131 dosyan\u0131n bulundu\u011Fu klas\xF6rden ba\u015Flat\u0131n.", nl: "Het bestand moet in de map staan waarin Accessfy draait (de projectmap). Verplaats het bestand naar het project, of start de tool vanuit de map waarin het staat." }
    ),
    "outside_workspace"
  );
}
function hiddenComponent(root, p) {
  const rel = relative3(root, p);
  return rel.split(/[\\/]/).some((seg) => seg.startsWith("."));
}
function hiddenError() {
  return new LocalFileError(
    tr2({
      en: "Accessfy does not write to files or folders whose name starts with a dot (such as .git, .github or .env). Choose a normal folder, for example accessfy-reports/.",
      tr: "Accessfy ad\u0131 nokta ile ba\u015Flayan dosya ya da klas\xF6rlere (.git, .github, .env gibi) yazmaz. Normal bir klas\xF6r se\xE7in, \xF6r. accessfy-reports/.",
      nl: "Accessfy schrijft niet naar bestanden of mappen waarvan de naam met een punt begint (zoals .git, .github of .env). Kies een gewone map, bijvoorbeeld accessfy-reports/."
    }),
    "hidden_path"
  );
}
function hasAllowedExtension(name, exts) {
  const n = name.toLowerCase();
  return exts.some((e) => n.endsWith(e.toLowerCase()) && n.length > e.length);
}
function extensionError(exts) {
  const list = exts.join(", ");
  return new LocalFileError(
    tr2({
      en: `The file name must end with ${list} for this format. Choose a matching name, or give a folder and Accessfy names the file.`,
      tr: `Bu bi\xE7imde dosya ad\u0131 ${list} ile bitmeli. Uygun bir ad se\xE7in ya da bir klas\xF6r verin, ad\u0131 Accessfy koysun.`,
      nl: `Voor deze indeling moet de bestandsnaam eindigen op ${list}. Kies een passende naam, of geef een map op, dan geeft Accessfy het bestand een naam.`
    }),
    "bad_extension"
  );
}
async function resolveOutputTarget(out, defaultDir, fileName, root, rules = {}) {
  const base = await workspaceRoot2(root);
  let target;
  let explicit = false;
  if (out === void 0 || out.trim() === "") target = join3(base, defaultDir, fileName);
  else {
    let abs = resolve3(base, out);
    const given = resolve3(root ?? process.cwd());
    if (!inside(base, abs) && given !== base && inside(given, abs)) abs = join3(base, relative3(given, abs));
    let isDir = /[\\/]$/.test(out);
    if (!isDir) {
      const st = await fs2.lstat(abs).catch(() => null);
      isDir = st?.isDirectory() === true;
    }
    target = isDir ? join3(abs, fileName) : abs;
    explicit = !isDir;
  }
  if (!inside(base, target)) throw outsideError();
  if (hiddenComponent(base, target)) throw hiddenError();
  if (rules.exts && !hasAllowedExtension(basename2(target), rules.exts)) throw extensionError(rules.exts);
  const parent = dirname3(target);
  let probe = parent;
  for (; ; ) {
    const st = await fs2.lstat(probe).catch(() => null);
    if (st) break;
    const up = dirname3(probe);
    if (up === probe) break;
    probe = up;
  }
  const realProbe = await fs2.realpath(probe).catch(() => null);
  if (!realProbe || !inside(base, realProbe)) throw outsideError();
  if (hiddenComponent(base, realProbe)) throw hiddenError();
  await fs2.mkdir(parent, { recursive: true });
  const realParent = await fs2.realpath(parent);
  if (!inside(base, realParent)) throw outsideError();
  if (hiddenComponent(base, realParent)) throw hiddenError();
  return { path: join3(realParent, basename2(target)), explicit };
}
async function ensureOutputDir(dir, root) {
  const probe = await resolveOutputTarget(`${dir.replace(/[\\/]+$/, "") || "."}/`, ".", "accessfy-probe", root);
  return dirname3(probe.path);
}
function existsError(name, hint) {
  return new LocalFileError(
    hint === "cli" ? tr2({
      en: `The file ${name} already exists, so it was not replaced. Choose another name, or add --force to replace it.`,
      tr: `${name} dosyas\u0131 zaten var; \xFCzerine yaz\u0131lmad\u0131. Ba\u015Fka bir ad se\xE7in ya da \xFCzerine yazmak i\xE7in --force ekleyin.`,
      nl: `Het bestand ${name} bestaat al en is daarom niet vervangen. Kies een andere naam, of voeg --force toe om het te vervangen.`
    }) : tr2({
      en: `The file ${name} already exists, so it was not replaced. Choose another name or a folder, or set overwrite to true to replace it.`,
      tr: `${name} dosyas\u0131 zaten var; \xFCzerine yaz\u0131lmad\u0131. Ba\u015Fka bir ad ya da klas\xF6r se\xE7in veya \xFCzerine yazmak i\xE7in overwrite de\u011Ferini true yap\u0131n.`,
      nl: `Het bestand ${name} bestaat al en is daarom niet vervangen. Kies een andere naam of een map, of zet overwrite op true om het te vervangen.`
    }),
    "exists"
  );
}
function numbered(name, n) {
  const m = /^(.*?)(\.sarif\.json|\.[A-Za-z0-9]+)$/i.exec(name);
  return m && m[1] ? `${m[1]}-${n}${m[2]}` : `${name}-${n}`;
}
async function checkWritableTarget(target, root, opts = {}) {
  const base = await workspaceRoot2(root);
  const realParent = await fs2.realpath(dirname3(target)).catch(() => null);
  if (!realParent || !inside(base, realParent)) throw outsideError();
  let final = join3(realParent, basename2(target));
  if (hiddenComponent(base, final)) throw hiddenError();
  for (let n = 2; ; n++) {
    const st = await fs2.lstat(final).catch(() => null);
    if (st?.isSymbolicLink()) {
      throw new LocalFileError(tr2({ en: "The output path is a symbolic link; Accessfy does not write through links. Choose another file name.", tr: "\xC7\u0131kt\u0131 yolu bir sembolik ba\u011F; Accessfy ba\u011F \xFCzerinden yazmaz. Ba\u015Fka bir dosya ad\u0131 se\xE7in.", nl: "Het uitvoerpad is een symbolische koppeling; Accessfy schrijft niet via koppelingen. Kies een andere bestandsnaam." }), "symlink");
    }
    if (st && !st.isFile()) throw new LocalFileError(tr2({ en: "The output path is not a file. Choose a file name or a folder.", tr: "\xC7\u0131kt\u0131 yolu bir dosya de\u011Fil. Bir dosya ad\u0131 ya da klas\xF6r se\xE7in.", nl: "Het uitvoerpad is geen bestand. Kies een bestandsnaam of een map." }), "not_a_file");
    if (!st) return final;
    if (opts.overwrite) {
      if ((st.mode & 73) !== 0) {
        throw new LocalFileError(
          tr2({ en: `The file ${basename2(final)} can be run as a program, so Accessfy does not replace it. Choose another name.`, tr: `${basename2(final)} dosyas\u0131 program olarak \xE7al\u0131\u015Ft\u0131r\u0131labiliyor; Accessfy \xFCzerine yazmaz. Ba\u015Fka bir ad se\xE7in.`, nl: `Het bestand ${basename2(final)} kan als programma worden uitgevoerd, dus Accessfy vervangt het niet. Kies een andere naam.` }),
          "executable"
        );
      }
      return final;
    }
    if (!opts.unique || n > 1e3) throw existsError(basename2(final), opts.hint ?? "mcp");
    final = join3(realParent, numbered(basename2(target), n));
  }
}
async function writeLocalFile(target, bytes, root, opts = {}) {
  if (bytes.byteLength > MAX_LOCAL_WRITE_BYTES) {
    throw new LocalFileError(tr2({ en: "The file is larger than 64 MB and was not written. Choose a smaller report format.", tr: "Dosya 64 MB'tan b\xFCy\xFCk; yaz\u0131lmad\u0131. Daha k\xFC\xE7\xFCk bir rapor bi\xE7imi se\xE7in.", nl: "Het bestand is groter dan 64 MB en is niet geschreven. Kies een kleinere rapportindeling." }), "too_large");
  }
  const final = await checkWritableTarget(target, root, opts);
  if (hiddenComponent(await workspaceRoot2(root), final)) throw hiddenError();
  let fh;
  try {
    const flags = opts.overwrite && await fs2.lstat(final).catch(() => null) ? constants2.O_WRONLY | constants2.O_TRUNC | (constants2.O_NOFOLLOW ?? 0) : constants2.O_WRONLY | constants2.O_CREAT | constants2.O_EXCL | (constants2.O_NOFOLLOW ?? 0);
    fh = await fs2.open(final, flags, 420);
  } catch (err) {
    if (err.code === "EEXIST") throw existsError(basename2(final), opts.hint ?? "mcp");
    throw new LocalFileError(tr2({ en: "The output file could not be written. Check that the folder is writable.", tr: "\xC7\u0131kt\u0131 dosyas\u0131 yaz\u0131lamad\u0131. Klas\xF6re yazma izniniz oldu\u011Funu denetleyin.", nl: "Het uitvoerbestand kon niet worden geschreven. Controleer of er naar de map kan worden geschreven." }), "io");
  }
  try {
    await fh.writeFile(bytes);
  } finally {
    await fh.close();
  }
  return final;
}

// ../mcp-server/src/tool-report.ts
var TOOL_AUDIT_CONTRACT2 = "afy-tool-audit/1";
function isRecord(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function isToolAuditReport(v) {
  if (!isRecord(v) || v.contract !== TOOL_AUDIT_CONTRACT2) return false;
  const counts = v.counts;
  const lock = v.lock;
  return isRecord(counts) && typeof counts.issueCount === "number" && isRecord(lock) && typeof lock.lockedCount === "number" && typeof lock.openCount === "number" && Array.isArray(v.findings);
}
var TEXT = {
  en: {
    locked: (n, url) => `${n} ${n === 1 ? "finding" : "findings"} locked \u2014 upgrade your plan to see details: ${url}`,
    severity: { critical: "critical", serious: "serious", moderate: "moderate", minor: "minor" },
    fix: " [template fix available]",
    zero: "Note: automated checks catch only machine-measurable criteria; 0 findings does not mean WCAG conformance (keyboard, screen reader and content review need a person).",
    score: (s) => `Score: ${s === null ? "none (the page could not be measured)" : `${s}/100`}`,
    total: (n) => `Violations: ${n}`,
    breakdown: (c, s, m, mi) => `WCAG severity: critical ${c} \xB7 serious ${s} \xB7 moderate ${m} \xB7 minor ${mi}`,
    advisories: (n) => `Improvement suggestions: ${n} (best practice, not WCAG failures)`,
    open: (n) => `Findings with details: ${n}`,
    more: (n) => `  \u2026 ${n} more open ${n === 1 ? "finding" : "findings"} (use --format json for all)`,
    review: " [needs review]",
    suggestionsTitle: "Improvement suggestions (best practice, not WCAG violations):"
  },
  tr: {
    locked: (n, url) => `${n} bulgu kilitli \u2014 ayr\u0131nt\u0131 i\xE7in plan\u0131n\u0131z\u0131 y\xFCkseltin: ${url}`,
    severity: { critical: "kritik", serious: "ciddi", moderate: "orta", minor: "d\xFC\u015F\xFCk" },
    fix: " [\u015Fablon d\xFCzeltme var]",
    zero: "Not: otomatik denetim yaln\u0131z makinece \xF6l\xE7\xFClebilen \xF6l\xE7\xFCtleri yakalar; 0 bulgu WCAG uyumu demek de\u011Fildir (klavye, ekran okuyucu ve i\xE7erik incelemesi insan ister).",
    score: (s) => `Puan: ${s === null ? "yok (\xF6l\xE7\xFClemedi)" : `${s}/100`}`,
    total: (n) => `\u0130hlal: ${n}`,
    breakdown: (c, s, m, mi) => `WCAG \xF6nem d\xF6k\xFCm\xFC: kritik ${c} \xB7 ciddi ${s} \xB7 orta ${m} \xB7 d\xFC\u015F\xFCk ${mi}`,
    advisories: (n) => `\u0130yile\u015Ftirme \xF6nerileri: ${n} (en iyi uygulama, WCAG ihlali de\u011Fil)`,
    open: (n) => `Ayr\u0131nt\u0131s\u0131 a\xE7\u0131k bulgu: ${n}`,
    more: (n) => `  \u2026 ${n} a\xE7\u0131k bulgu daha (--format json ile tamam\u0131)`,
    review: " [inceleme gerekli]",
    suggestionsTitle: "\u0130yile\u015Ftirme \xF6nerileri (en iyi uygulama, WCAG ihlali de\u011Fil):"
  },
  nl: {
    locked: (n, url) => `${n} ${n === 1 ? "bevinding" : "bevindingen"} vergrendeld \u2014 upgrade uw abonnement voor details: ${url}`,
    severity: { critical: "kritiek", serious: "ernstig", moderate: "matig", minor: "gering" },
    fix: " [sjabloonoplossing beschikbaar]",
    zero: "Let op: automatische controles vinden alleen criteria die een machine kan meten; 0 bevindingen betekent geen WCAG-conformiteit (toetsenbord, schermlezer en inhoud vragen een mens).",
    score: (s) => `Score: ${s === null ? "geen (de pagina kon niet worden gemeten)" : `${s}/100`}`,
    total: (n) => `Overtredingen: ${n}`,
    breakdown: (c, s, m, mi) => `WCAG-ernst: kritiek ${c} \xB7 ernstig ${s} \xB7 matig ${m} \xB7 gering ${mi}`,
    advisories: (n) => `Verbeteraanbevelingen: ${n} (aanbevolen praktijk, geen WCAG-overtredingen)`,
    open: (n) => `Bevindingen met details: ${n}`,
    more: (n) => `  \u2026 nog ${n} open ${n === 1 ? "bevinding" : "bevindingen"} (gebruik --format json voor alles)`,
    review: " [controle nodig]",
    suggestionsTitle: "Verbeteraanbevelingen (aanbevolen praktijk, geen WCAG-overtredingen):"
  }
};
var ZERO_FINDINGS_NOTE2 = TEXT.en.zero;

// ../mcp-server/src/version.ts
var VERSION = "0.2.1";

// ../mcp-server/src/vendor/report-kit/fixes.ts
var HOWTO_URLS = {
  imgAlt: "https://www.w3.org/WAI/tutorials/images/decision-tree/",
  inputImageAlt: "https://www.w3.org/WAI/tutorials/images/functional/",
  svgAlt: "https://www.w3.org/WAI/WCAG22/Understanding/non-text-content.html",
  formLabel: "https://www.w3.org/WAI/tutorials/forms/labels/",
  htmlLang: "https://www.w3.org/WAI/WCAG22/Understanding/language-of-page.html",
  langValid: "https://www.w3.org/International/questions/qa-choosing-language-tags",
  buttonName: "https://www.w3.org/WAI/WCAG22/Understanding/name-role-value.html",
  linkName: "https://www.w3.org/WAI/WCAG22/Understanding/link-purpose-in-context.html",
  contrast: "https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html",
  contrastEnhanced: "https://www.w3.org/WAI/WCAG22/Understanding/contrast-enhanced.html",
  iframeTitle: "https://www.w3.org/WAI/WCAG22/Techniques/html/H64",
  tableHeaders: "https://www.w3.org/WAI/tutorials/tables/",
  duplicateId: "https://www.w3.org/WAI/WCAG22/Understanding/parsing.html",
  ariaHiddenFocus: "https://www.w3.org/WAI/standards-guidelines/act/rules/6cfa84/",
  headingName: "https://www.w3.org/WAI/WCAG22/Understanding/headings-and-labels.html"
};
var TEMPLATE_FIX_CODE_MAX = 2e3;
function isHowtoKey(v) {
  return typeof v === "string" && Object.prototype.hasOwnProperty.call(HOWTO_URLS, v);
}
var isRec2 = (x) => typeof x === "object" && x !== null && !Array.isArray(x);
function fixFromServer(raw, template) {
  if (!isRec2(raw)) return null;
  if (raw.kind === "code") {
    const html = typeof raw.html === "string" ? raw.html : "";
    return html !== "" && html.length <= TEMPLATE_FIX_CODE_MAX ? { kind: "code", code: html, template } : null;
  }
  if (raw.kind === "howto") return isHowtoKey(raw.key) ? { kind: "howto", howto: raw.key, template } : null;
  const code = typeof raw.code === "string" ? raw.code : "";
  const source = typeof raw.source === "string" ? raw.source : "";
  const css = typeof raw.css === "string" ? raw.css : "";
  if (!code && !source && !css) return null;
  return { ...code ? { code } : {}, ...css ? { css } : {}, ...source ? { source } : {}, ...raw.template === true ? { template: true } : {} };
}
function fixHowto(tr3, f) {
  const key = f.fix?.howto;
  if (!isHowtoKey(key)) return null;
  return { key, text: tr3.t(`rk_howto_${key}`), url: HOWTO_URLS[key] };
}
function hasFix(f) {
  if (f.locked === true) return false;
  return Boolean(f.fix?.code || f.fix_code || isHowtoKey(f.fix?.howto));
}
function fixedFindings(m) {
  return m.findings.filter(hasFix);
}
function isTemplateFix(f) {
  return f.fix?.kind === "code" || f.fix?.kind === "howto" || f.fix?.template === true;
}
function summaryFixFindings(m) {
  return m.findings.filter((f) => hasFix(f) && isTemplateFix(f));
}
function fixLabel(tr3, f) {
  return f.fix?.template === true ? tr3.t("fix_template_label") : tr3.t("report_code_fix");
}
function fixPlainText(tr3, f) {
  const code = f.fix?.code || f.fix_code || "";
  if (code) return code;
  const h = fixHowto(tr3, f);
  return h ? `${h.text} ${h.url}` : "";
}

// ../mcp-server/src/vendor/report-kit/adapters.ts
var isRec3 = (x) => typeof x === "object" && x !== null && !Array.isArray(x);
var str2 = (v) => typeof v === "string" ? v : "";
var strOrNull = (v) => typeof v === "string" && v !== "" ? v : null;
var num = (v) => typeof v === "number" && Number.isFinite(v) ? v : null;
var cnt = (v) => typeof v === "number" && Number.isInteger(v) && v >= 0 ? v : 0;
var isoOf = (v) => {
  if (typeof v === "number" && Number.isFinite(v)) return new Date(v).toISOString();
  if (typeof v === "string" && !Number.isNaN(Date.parse(v))) return new Date(v).toISOString();
  return (/* @__PURE__ */ new Date(0)).toISOString();
};
function severityCounts(v) {
  if (!isRec3(v)) return null;
  const out = zeroSeverity();
  for (const s of SEVERITIES2) out[s] = cnt(v[s]);
  return out;
}
function lockedRow(r) {
  const kind = r.kind === "review" || r.kind === "suggestion" || r.kind === "third" || r.kind === "error" ? r.kind : r.advisory === true ? "suggestion" : void 0;
  const reason = r.lockReason === "limit" || r.lockReason === "aaa" || r.lockReason === "summary" ? r.lockReason : void 0;
  return {
    locked: true,
    severity: str2(r.severity) || "minor",
    ...kind ? { kind } : {},
    ...typeof r.level === "string" ? { level: r.level } : {},
    ...reason ? { lockReason: reason } : {},
    ...typeof r.criterion === "string" && r.criterion ? { criterion: r.criterion } : {},
    ...typeof r.pageUrl === "string" && r.pageUrl ? { pageUrl: r.pageUrl } : {}
  };
}
function principlesOf(v) {
  if (!isRec3(v)) return null;
  const out = {};
  for (const k of ["P", "O", "U", "R"]) {
    const p = v[k];
    if (!isRec3(p)) return null;
    out[k] = { score: num(p.score), pass: cnt(p.pass), fail: cnt(p.fail), review: cnt(p.review), na: cnt(p.na) };
  }
  return out;
}
function standardsOf(v) {
  if (!Array.isArray(v)) return null;
  const out = v.filter(isRec3).filter((s) => typeof s.id === "string").map((s) => ({
    id: s.id,
    basis: str2(s.basis),
    applicable: cnt(s.applicable),
    pass: cnt(s.pass),
    fail: cnt(s.fail),
    review: cnt(s.review),
    pct: num(s.pct)
  }));
  return out.length ? out : null;
}
function finish(base, counts) {
  const local = countFindings(base.findings);
  const merged = unifyErrors({ ...local, ...counts ?? {}, bySeverity: counts?.bySeverity ?? local.bySeverity });
  return { schema: REPORT_SCHEMA, schemaVersion: REPORT_SCHEMA_VERSION, ...base, counts: merged };
}
function fromMcpBundle(raw, ctx = {}) {
  if (!isRec3(raw) || raw.success === false || !isRec3(raw.data)) return null;
  const d = raw.data;
  if (!Array.isArray(d.findings)) return null;
  const url = ctx.url ?? (str2(d.url) || str2(isRec3(d.page) ? d.page.url : ""));
  const template = !(isRec3(d.lock) && d.lock.fullFix === true);
  const findings = d.findings.filter(isRec3).map((f) => {
    if (f.locked === true) return lockedRow(f);
    const el = isRec3(f.element) ? f.element : null;
    const fix = fixFromServer(f.fix, template);
    const advisory = f.kind === "advisory" || f.bestPractice === true || f.advisory === true;
    const conf = str2(f.confidence);
    const review = f.kind === "review" || conf === "manual_required";
    const out = {
      ruleId: str2(f.rule) || str2(f.ruleId) || "unknown",
      criterion: str2(f.criterion),
      level: str2(f.level),
      severity: str2(f.severity) || "moderate",
      confidence: review ? "manual" : conf || "automated",
      message: str2(f.message),
      ...f.title ? { title: str2(f.title) } : {},
      ...f.remediation ? { remediation: str2(f.remediation) } : {},
      wcagUrl: strOrNull(f.wcagUrl),
      pageUrl: str2(f.pageUrl) || url,
      selector: str2(f.selector),
      element: el ? { outerHtml: str2(el.outerHtml) || void 0 } : null,
      fix,
      ...advisory ? { bestPractice: true } : {}
    };
    return out;
  });
  if (isRec3(d.counts)) markCountedAdvisories(findings, d.counts);
  const sum = isRec3(d.summary) ? d.summary : {};
  const total = typeof sum.total === "number" ? sum.total : void 0;
  const model = finish({
    source: "mcp",
    site: { host: hostOf(url), startUrl: url },
    finishedAt: isoOf(ctx.finishedAt ?? Date.now()),
    standard: ctx.standard ?? "WCAG2AA",
    engineVersion: ctx.engineVersion ?? null,
    score: num(d.score),
    pages: 1,
    principles: principlesOf(d.principles),
    standards: standardsOf(d.standards),
    findings,
    ...total !== void 0 ? { totalFindings: total } : {},
    auditId: ctx.auditId ?? null
  }, severityCounts(sum.by_severity ?? sum.bySeverity) ? { bySeverity: severityCounts(sum.by_severity ?? sum.bySeverity) } : null);
  if (isRec3(d.counts)) applyEngineCounts(model, d.counts);
  return model;
}
function markCountedAdvisories(findings, counts) {
  const cc = isRec3(counts.criterionCounts) ? counts.criterionCounts : null;
  if (!cc) return;
  for (const f of findings) {
    if (f.locked === true || f.bestPractice || f.thirdParty) continue;
    const crit = f.criterion.trim();
    const n = /^[1-4]\.\d+\.\d+$/.test(crit) ? cc[crit] : 0;
    if (typeof n !== "number" || n <= 0) f.bestPractice = true;
  }
}
var engineCount = (x) => typeof x === "number" && Number.isFinite(x) && x >= 0 ? Math.floor(x) : null;
function applyEngineCounts(model, counts) {
  const v = engineCount(counts.wcagIssueCount);
  if (v !== null) model.counts.violations = v;
  const sev = severityCounts(counts.wcagBySeverity);
  if (sev) model.counts.bySeverity = sev;
  const fc = engineCount(counts.failedCriteria);
  if (fc !== null) model.counts.failedCriteria = fc;
  const rv = engineCount(counts.reviewCount);
  if (rv !== null) model.counts.review = rv;
  const bp = engineCount(counts.bestPracticeIssueCount);
  if (bp !== null) model.counts.practice = bp;
  unifyErrors(model.counts);
  return model;
}
function fromCiEnvelope(data, ctx) {
  if (!isRec3(data)) return null;
  const run = isRec3(data.sarif) && Array.isArray(data.sarif.runs) && isRec3(data.sarif.runs[0]) ? data.sarif.runs[0] : null;
  const results = run && Array.isArray(run.results) ? run.results.filter(isRec3) : [];
  const lvl = { error: "serious", warning: "moderate", note: "minor" };
  const findings = results.map((r) => {
    const props = isRec3(r.properties) ? r.properties : {};
    if (props.locked === true) return lockedRow(props);
    const loc = Array.isArray(r.locations) && isRec3(r.locations[0]) ? r.locations[0] : {};
    const logical = Array.isArray(loc.logicalLocations) && isRec3(loc.logicalLocations[0]) ? loc.logicalLocations[0] : {};
    return {
      ruleId: str2(r.ruleId) || "unknown",
      criterion: str2(props.criterion),
      level: str2(props.level),
      severity: str2(props.severity) || lvl[str2(r.level)] || "moderate",
      confidence: r.kind === "review" ? "manual" : str2(props.confidence) || "automated",
      message: isRec3(r.message) ? str2(r.message.text) : "",
      pageUrl: ctx.url,
      selector: str2(logical.fullyQualifiedName) || str2(logical.name)
    };
  });
  const allSev = severityCounts(data.all_by_severity);
  const allFailed = Array.isArray(data.all_failed_criteria) ? data.all_failed_criteria.filter((x) => typeof x === "string").length : null;
  const failed = allFailed ?? (Array.isArray(data.failed_criteria) ? data.failed_criteria.filter((x) => typeof x === "string").length : null);
  const wcag = allSev ? SEVERITIES2.reduce((a, s) => a + allSev[s], 0) : null;
  const total = typeof data.total_violations === "number" ? cnt(data.total_violations) : null;
  const counts = wcag !== null ? { violations: wcag, bySeverity: allSev, ...total !== null && total >= wcag ? { practice: total - wcag } : {}, ...failed !== null ? { failedCriteria: failed } : {} } : {
    ...typeof data.violations_count === "number" ? { errors: cnt(data.violations_count) } : {},
    ...failed !== null ? { failedCriteria: failed } : {},
    ...severityCounts(data.by_severity) ? { bySeverity: severityCounts(data.by_severity) } : {}
  };
  return finish({
    source: "ci",
    site: { host: hostOf(ctx.url), startUrl: ctx.url },
    finishedAt: isoOf(ctx.finishedAt ?? Date.now()),
    standard: ctx.standard ?? "WCAG2AA",
    engineVersion: ctx.engineVersion ?? null,
    score: num(data.score),
    pages: 1,
    principles: null,
    standards: null,
    findings,
    ...typeof data.total_violations === "number" ? { totalFindings: data.total_violations } : {},
    auditId: ctx.auditId ?? strOrNull(data.auditId) ?? null
  }, counts);
}

// ../mcp-server/src/vendor/report-kit/labels.ts
function standardLabel(tr3, std, gateLevel) {
  if (gateLevel === "A" || gateLevel === "AA" || gateLevel === "AAA") return tr3.t("std_scan_gate", { gate: gateLevel });
  switch (std) {
    case "WCAG2A":
      return tr3.t("std_a");
    case "WCAG2AAA":
      return tr3.t("std_aaa");
    case "Section508":
      return tr3.t("std_508");
    case "EAA":
      return tr3.t("std_eaa");
    case "ADA":
      return tr3.t("std_ada");
    default:
      return tr3.t("std_aa");
  }
}
function deviceLabel(tr3, d) {
  return d === "mobile" ? tr3.t("device_mobile") : d === "both" ? tr3.t("device_both") : tr3.t("device_desktop");
}
function engineLabel(tr3, v) {
  return v ? tr3.t("report_engine", { v }) : tr3.t("report_engine_name");
}
function severityLabel(tr3, sev) {
  const k = `sev_${sev}`;
  const m = tr3.t(k);
  return m === k ? sev : m;
}
function kindLabel(tr3, kind) {
  return kind === "error" ? tr3.t("kind_error") : kind === "review" ? tr3.t("kind_review") : kind === "third" ? tr3.t("kind_third") : tr3.t("kind_practice");
}
function passLabel(tr3, pass) {
  return pass === "overlay" ? tr3.t("pass_overlay") : pass === "afy" ? tr3.t("pass_afy") : tr3.t("pass_base");
}
function skipLabel(tr3, reason) {
  const k = `skip_${reason}`;
  const m = tr3.t(k);
  return m === k ? tr3.t("skip_other") : m;
}
function statusLabel(tr3, s) {
  return s === "stopped" ? tr3.t("tag_stopped") : s === "failed" ? tr3.t("tag_failed") : tr3.t("tag_complete");
}
function lockReasonText(tr3, r, tier) {
  if ((r ?? "limit") === "limit" && tier === "free") return tr3.t("lock_reason_limit_paid");
  return r === "aaa" ? tr3.t("lock_reason_aaa") : r === "summary" ? tr3.t("lock_reason_summary") : tr3.t("lock_reason_limit");
}
function scoreText2(tr3, score2) {
  return typeof score2 === "number" && Number.isFinite(score2) ? tr3.fixed1(score2) : "-";
}
function headlineLabel(tr3, m) {
  return usesViolations(m) ? tr3.t("stat_violations") : tr3.t("stat_errors");
}
function summaryExport(tr3, m) {
  const rows = [
    [tr3.t("x_site"), m.site.host],
    [tr3.t("x_start_url"), m.site.startUrl],
    [tr3.t("x_date"), tr3.dateTime(m.finishedAt)],
    [tr3.t("x_standard"), standardLabel(tr3, m.standard, m.gateLevel)],
    [tr3.t("stat_score"), scoreText2(tr3, m.score)],
    [tr3.t("stat_pages"), m.pages],
    [headlineLabel(tr3, m), headlineCount(m)],
    [tr3.t("stat_failed_criteria"), m.counts.failedCriteria]
  ];
  const top = criterionGroups(m.findings, headlineKinds(m)).slice(0, SUMMARY_TOP).map((g) => ({
    criterion: g.criterion,
    title: scTitleIn(g.criterion, tr3.lang) || g.criterion,
    severity: g.severity ? severityLabel(tr3, g.severity) : "-",
    severityKey: g.severity
  }));
  return { rows, top };
}
function topTitle(tr3, n) {
  return n > 0 ? tr3.tp("sp_top_findings", n) : tr3.t("report_issues_title");
}
function summaryNote(tr3, n) {
  return n > 0 ? tr3.tp("rk_summary_note", n) : tr3.t("rk_summary_note_none");
}
function findingMessage(f) {
  if (f.locked === true) return "";
  return (f.message || f.title || f.ruleId || "").trim();
}

// ../mcp-server/src/vendor/report-kit/utf8.ts
function utf8(s) {
  const out = [];
  for (let i = 0; i < s.length; i++) {
    let c = s.charCodeAt(i);
    if (c >= 55296 && c <= 56319 && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 56320 && d <= 57343) {
        c = 65536 + (c - 55296 << 10) + (d - 56320);
        i++;
      } else c = 65533;
    } else if (c >= 55296 && c <= 57343) c = 65533;
    if (c < 128) out.push(c);
    else if (c < 2048) out.push(192 | c >> 6, 128 | c & 63);
    else if (c < 65536) out.push(224 | c >> 12, 128 | c >> 6 & 63, 128 | c & 63);
    else out.push(240 | c >> 18, 128 | c >> 12 & 63, 128 | c >> 6 & 63, 128 | c & 63);
  }
  return Uint8Array.from(out);
}
function fnv1a(s) {
  let h = 2166136261;
  const bytes = utf8(s);
  for (let i = 0; i < bytes.length; i++) {
    h ^= bytes[i];
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h.toString(16).padStart(8, "0");
}

// ../mcp-server/src/vendor/report-kit/xlsx.ts
var XLSX_MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
var crcTable = null;
function crc32(data) {
  if (!crcTable) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 3988292384 ^ c >>> 1 : c >>> 1;
      crcTable[n] = c >>> 0;
    }
  }
  let crc = 4294967295;
  for (let i = 0; i < data.length; i++) crc = crcTable[(crc ^ data[i]) & 255] ^ crc >>> 8;
  return (crc ^ 4294967295) >>> 0;
}
function concat(parts) {
  const total = parts.reduce((a, b) => a + b.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
function zip(files, now) {
  const parts = [];
  const central = [];
  let offset = 0;
  const dosTime = now.getHours() << 11 | now.getMinutes() << 5 | Math.floor(now.getSeconds() / 2);
  const dosDate = now.getFullYear() - 1980 << 9 | now.getMonth() + 1 << 5 | now.getDate();
  for (const f of files) {
    const name = utf8(f.name);
    const crc = crc32(f.data);
    const local = new DataView(new ArrayBuffer(30));
    local.setUint32(0, 67324752, true);
    local.setUint16(4, 20, true);
    local.setUint16(6, 2048, true);
    local.setUint16(8, 0, true);
    local.setUint16(10, dosTime, true);
    local.setUint16(12, dosDate, true);
    local.setUint32(14, crc, true);
    local.setUint32(18, f.data.length, true);
    local.setUint32(22, f.data.length, true);
    local.setUint16(26, name.length, true);
    local.setUint16(28, 0, true);
    parts.push(new Uint8Array(local.buffer), name, f.data);
    const cd = new DataView(new ArrayBuffer(46));
    cd.setUint32(0, 33639248, true);
    cd.setUint16(4, 20, true);
    cd.setUint16(6, 20, true);
    cd.setUint16(8, 2048, true);
    cd.setUint16(10, 0, true);
    cd.setUint16(12, dosTime, true);
    cd.setUint16(14, dosDate, true);
    cd.setUint32(16, crc, true);
    cd.setUint32(20, f.data.length, true);
    cd.setUint32(24, f.data.length, true);
    cd.setUint16(28, name.length, true);
    cd.setUint16(30, 0, true);
    cd.setUint16(32, 0, true);
    cd.setUint16(34, 0, true);
    cd.setUint16(36, 0, true);
    cd.setUint32(38, 0, true);
    cd.setUint32(42, offset, true);
    central.push(new Uint8Array(cd.buffer), name);
    offset += 30 + name.length + f.data.length;
  }
  const cdSize = central.reduce((a, b) => a + b.length, 0);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 101010256, true);
  end.setUint16(8, files.length, true);
  end.setUint16(10, files.length, true);
  end.setUint32(12, cdSize, true);
  end.setUint32(16, offset, true);
  return concat([...parts, ...central, new Uint8Array(end.buffer)]);
}
function formulaSafe(s) {
  return /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
}
function esc(s) {
  return s.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "").slice(0, 32e3).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
function colName(i) {
  let s = "";
  let n = i + 1;
  while (n > 0) {
    const m = (n - 1) % 26;
    s = String.fromCharCode(65 + m) + s;
    n = Math.floor((n - 1) / 26);
  }
  return s;
}
function sheetXml(sheet, guard) {
  const cols = sheet.widths?.length ? `<cols>${sheet.widths.map((w, i) => `<col min="${i + 1}" max="${i + 1}" width="${w}" customWidth="1"/>`).join("")}</cols>` : "";
  const rows = sheet.rows.map((row2, r) => {
    const cells = row2.map((v, c) => {
      const ref = `${colName(c)}${r + 1}`;
      const style = r === 0 ? ' s="1"' : "";
      if (v === null || v === void 0 || v === "") return "";
      if (typeof v === "number" && Number.isFinite(v)) return `<c r="${ref}"${style}><v>${v}</v></c>`;
      const text = guard ? formulaSafe(String(v)) : String(v);
      return `<c r="${ref}" t="inlineStr"${style}><is><t xml:space="preserve">${esc(text)}</t></is></c>`;
    }).join("");
    return `<row r="${r + 1}">${cells}</row>`;
  }).join("");
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>${cols}<sheetData>${rows}</sheetData></worksheet>`;
}
function safeSheetName(name, used) {
  let base = name.replace(/[[\]:*?/\\]/g, " ").slice(0, 31) || "Sheet";
  let n = 2;
  while (used.has(base)) base = `${base.slice(0, 28)} ${n++}`;
  used.add(base);
  return base;
}
function buildXlsxBytes(sheets, opts = {}) {
  const used = /* @__PURE__ */ new Set();
  const names = sheets.map((s) => safeSheetName(s.name, used));
  const files = [];
  const add = (name, text) => {
    files.push({ name, data: utf8(text) });
  };
  add(
    "[Content_Types].xml",
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' + sheets.map((_, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join("") + "</Types>"
  );
  add(
    "_rels/.rels",
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'
  );
  add(
    "xl/workbook.xml",
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>' + names.map((n, i) => `<sheet name="${esc(n)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join("") + "</sheets></workbook>"
  );
  add(
    "xl/_rels/workbook.xml.rels",
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + sheets.map((_, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join("") + `<Relationship Id="rId${sheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`
  );
  add(
    "xl/styles.xml",
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs></styleSheet>'
  );
  sheets.forEach((s, i) => add(`xl/worksheets/sheet${i + 1}.xml`, sheetXml(s, opts.guardFormulas === true)));
  return zip(files, opts.date ?? /* @__PURE__ */ new Date());
}

// ../mcp-server/src/vendor/report-kit/excel.ts
function summarySheets(m, lang) {
  const tr3 = translator(lang);
  const x = summaryExport(tr3, m);
  const rows = [
    [tr3.t("x_field"), tr3.t("x_value")],
    ...x.rows,
    ["", ""],
    [topTitle(tr3, x.top.length), tr3.t("x_severity")],
    ...x.top.map((f) => [`${f.criterion} ${f.title}`.trim(), f.severity]),
    ["", ""],
    // Planın şablon düzeltme hakkı (inceleme 3 RK1): ölçüt + ad ve düzeltme (seçici / ileti / hatalı kod yok).
    ...summaryFixRows(tr3, m),
    [summaryNote(tr3, x.top.length), ""]
  ];
  return [{ name: tr3.t("x_sheet_summary"), rows, widths: [48, 40] }];
}
function summaryFixRows(tr3, m) {
  const list = summaryFixFindings(m);
  if (!list.length) return [];
  return [
    [tr3.t("x_criterion_title"), tr3.t("x_fix")],
    ...list.map((f) => {
      const crit = /^[1-4]\.\d+\.\d+$/.test(f.criterion) ? f.criterion : "";
      return [crit ? `${crit} ${scTitleIn(crit, tr3.lang) || crit}` : tr3.t("kind_practice"), fixPlainText(tr3, f)];
    }),
    ["", ""]
  ];
}
function fullSheets(m, lang) {
  const tr3 = translator(lang);
  const counts = usesViolations(m) ? [
    [tr3.t("stat_score"), scoreText2(tr3, m.score)],
    [tr3.t("stat_pages"), m.pages],
    [tr3.t("stat_violations"), headlineCount(m)],
    [tr3.t("stat_failed_criteria"), m.counts.failedCriteria],
    [tr3.t("stat_review"), m.counts.review],
    [tr3.t("stat_suggestions"), m.counts.practice]
  ] : [
    [tr3.t("stat_score"), scoreText2(tr3, m.score)],
    [tr3.t("stat_pages"), m.pages],
    [tr3.t("stat_errors"), m.counts.errors],
    [tr3.t("stat_failed_criteria"), m.counts.failedCriteria],
    [tr3.t("stat_review"), m.counts.review]
  ];
  const summary = [
    [tr3.t("x_field"), tr3.t("x_value")],
    [tr3.t("x_site"), m.site.host],
    [tr3.t("x_start_url"), m.site.startUrl],
    [tr3.t("x_date"), tr3.dateTime(m.finishedAt)],
    ...typeof m.durationMs === "number" ? [[tr3.t("x_duration"), `${Math.round(m.durationMs / 1e3)} s`]] : [],
    [tr3.t("x_standard"), standardLabel(tr3, m.standard, m.gateLevel)],
    [tr3.t("x_device"), deviceLabel(tr3, m.device)],
    ...m.cleanSession ? [[tr3.t("fact_session"), tr3.t("fact_session_clean")]] : [],
    ...counts,
    [tr3.t("fact_third_party"), m.counts.thirdParty],
    [tr3.t("fact_overlay"), m.overlayName ? m.overlayName : tr3.t("fact_overlay_none")],
    [tr3.t("x_status"), statusLabel(tr3, m.status)],
    [tr3.t("x_engine"), engineLabel(tr3, m.engineVersion)]
  ];
  const issues = [
    [
      tr3.t("x_page"),
      tr3.t("x_device"),
      tr3.t("x_pass"),
      tr3.t("x_criterion"),
      tr3.t("x_criterion_title"),
      tr3.t("x_level"),
      tr3.t("x_severity"),
      tr3.t("x_type"),
      tr3.t("x_rule"),
      tr3.t("x_message"),
      tr3.t("x_selector"),
      tr3.t("x_html"),
      tr3.t("x_remediation"),
      tr3.t("x_fix"),
      tr3.t("x_link")
    ]
  ];
  const tier = m.access?.tier ?? null;
  for (const f of m.findings) {
    const crit = f.criterion || "";
    const critTitle = crit ? scTitleIn(crit, tr3.lang) || crit : tr3.t("kind_practice");
    if (isLocked(f)) {
      issues.push([
        f.pageUrl ?? m.site.startUrl,
        deviceLabel(tr3, void 0),
        passLabel(tr3, void 0),
        crit || "-",
        critTitle,
        f.level ?? "",
        severityLabel(tr3, String(f.severity)),
        kindLabel(tr3, issueKind(f)),
        "",
        `${tr3.t("lock_locked")}: ${lockReasonText(tr3, f.lockReason, tier)}`,
        "",
        "",
        "",
        "",
        ""
      ]);
      continue;
    }
    issues.push([
      f.pageUrl,
      deviceLabel(tr3, f.device),
      passLabel(tr3, f.pass),
      crit || "-",
      critTitle,
      f.level,
      severityLabel(tr3, String(f.severity)),
      kindLabel(tr3, issueKind(f)),
      f.ruleId,
      findingMessage(f),
      f.selector,
      failingHtml(f),
      f.remediation ?? "",
      fixPlainText(tr3, f),
      f.wcagUrl ?? fixHowto(tr3, f)?.url ?? ""
    ]);
  }
  const pageRows = [[tr3.t("x_page"), tr3.t("x_device"), tr3.t("x_pass"), tr3.t("stat_score"), tr3.t("stat_errors"), tr3.t("stat_review"), tr3.t("fact_third_party"), tr3.t("x_http")]];
  for (const p of m.pageList ?? []) {
    const url = p.summary ? `${p.url} (${tr3.t("summary_page_tag")})` : p.url;
    pageRows.push([url, deviceLabel(tr3, p.device), passLabel(tr3, p.pass), p.score ?? "", p.errors ?? "", p.review ?? "", p.thirdParty ?? "", p.status ?? ""]);
  }
  const skipped = [[tr3.t("x_page"), tr3.t("x_reason"), tr3.t("x_http")], ...(m.skipped ?? []).map((x) => [x.url, skipLabel(tr3, x.reason), x.status ?? ""])];
  return [
    { name: tr3.t("x_sheet_summary"), rows: summary, widths: [28, 60] },
    { name: tr3.t("x_sheet_issues"), rows: issues, widths: [48, 12, 14, 10, 32, 7, 12, 16, 22, 60, 40, 60, 60, 60, 40] },
    { name: tr3.t("x_sheet_pages"), rows: pageRows, widths: [60, 12, 14, 8, 8, 10, 12, 8] },
    { name: tr3.t("x_sheet_skipped"), rows: skipped, widths: [60, 30, 8] }
  ];
}
function toXlsx(m, mode, opts) {
  const sheets = mode === "summary" ? summarySheets(m, opts.lang) : fullSheets(m, opts.lang);
  return buildXlsxBytes(sheets, { date: opts.date, guardFormulas: true });
}

// ../mcp-server/src/vendor/report-kit/logo.ts
var LOGO_DATA_URI = "data:image/png;base64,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";

// ../mcp-server/src/vendor/report-kit/html.ts
var esc2 = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
function safeHref(url) {
  const s = String(url ?? "").trim();
  return /^https?:\/\/[^\s"'<>]+$/i.test(s) ? s : null;
}
function safeImg(src) {
  const s = String(src ?? "").trim();
  return /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(s) ? s : null;
}
var CSS = `
:root{--brand:#2159cd;--brand-ink:#163f96;--ink:#172033;--muted:#465266;--line:#d9e0ea;--bg:#f4f6fa;--card:#ffffff;--soft:#eef3fc;
--crit:#9b1c1c;--crit-bg:#fdeaea;--ser:#8a3a00;--ser-bg:#fdf0e3;--mod:#6b4f00;--mod-bg:#fbf4d6;--min:#1d4ea8;--min-bg:#e8f0fd}
*{box-sizing:border-box}
html{font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;color:var(--ink);background:var(--bg)}
body{margin:0}
a{color:var(--brand)}a:hover{color:var(--brand-ink)}
a:focus-visible,summary:focus-visible{outline:3px solid var(--brand);outline-offset:2px;border-radius:4px}
.skip{position:absolute;left:-999px;top:0;background:var(--brand);color:#fff;padding:8px 14px;border-radius:0 0 8px 0;z-index:9}
.skip:focus{left:0}
.wrap{max-width:1080px;margin:0 auto;padding:28px 24px 56px}
header.top{display:flex;gap:18px;align-items:center;padding:22px 24px;background:var(--card);border:1px solid var(--line);border-radius:16px;border-top:5px solid var(--brand)}
header.top img{width:56px;height:56px;border-radius:12px;flex:none}
.eyebrow{margin:0;font-size:12.5px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--brand)}
h1{margin:2px 0 2px;font-size:26px;line-height:1.2}
.site{margin:0;font-weight:600}
.meta{margin:4px 0 0;color:var(--muted);font-size:13.5px}
section{margin-top:22px;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:22px 24px}
h2{margin:0 0 6px;font-size:19px}
h3{margin:0;font-size:16px}
.intro{margin:0 0 14px;color:var(--muted)}
.hero{display:grid;grid-template-columns:220px 1fr;gap:22px;align-items:start}
.score{border-radius:14px;background:var(--soft);padding:18px;text-align:center}
.ring{position:relative;width:150px;height:150px;margin:0 auto}
.ring svg{position:absolute;inset:0;width:150px;height:150px;transform:rotate(-90deg)}
.ring .trk{fill:none;stroke:#d3dcec;stroke-width:12}.ring .arc{fill:none;stroke:var(--brand);stroke-width:12;stroke-linecap:round}
.ring .in{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.score .num{font-size:40px;font-weight:700;line-height:1;color:var(--brand-ink);font-variant-numeric:tabular-nums}
.score .of{color:var(--muted);font-size:13px}
.delta{margin:8px 0 0;font-size:13px;color:var(--muted)}.delta b{font-variant-numeric:tabular-nums}
.d-up b{color:#11613a}.d-down b{color:var(--crit)}
.trend{margin:14px 0 0}.trend p{margin:0 0 6px;font-size:12.5px;font-weight:600;color:var(--muted)}
.trend svg{display:block;width:100%;max-width:420px;height:64px}.trend rect{fill:#7d9be0}.trend rect.now{fill:var(--brand)}
.band{display:inline-block;margin-top:8px;font-size:12.5px;font-weight:600;padding:3px 10px;border-radius:999px;border:1px solid currentColor}
.band-high{color:#11613a}.band-mid{color:#6b4f00}.band-low{color:var(--crit)}
dl.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:0}
dl.stats div{border:1px solid var(--line);border-radius:12px;padding:10px 12px}
dl.stats dt{font-size:12.5px;color:var(--muted)}dl.stats dd{margin:2px 0 0;font-size:22px;font-weight:700;font-variant-numeric:tabular-nums}
.sevbar{display:flex;height:12px;border-radius:999px;overflow:hidden;background:var(--line);margin:16px 0 8px}
.sevbar span{display:block;height:100%}
.s-critical{background:#c53030}.s-serious{background:#dd6b20}.s-moderate{background:#b7791f}.s-minor{background:#3f74d6}
.legend{display:flex;flex-wrap:wrap;gap:6px 14px;margin:0;padding:0;list-style:none;font-size:13px;color:var(--muted)}
.legend i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.badge{display:inline-block;font-size:12px;font-weight:600;padding:2px 9px;border-radius:999px;white-space:nowrap}
.b-critical{color:var(--crit);background:var(--crit-bg)}.b-serious{color:var(--ser);background:var(--ser-bg)}
.b-moderate{color:var(--mod);background:var(--mod-bg)}.b-minor{color:var(--min);background:var(--min-bg)}.b-none{color:var(--muted);background:var(--bg)}
.lvl{display:inline-block;font-size:11.5px;font-weight:700;padding:1px 7px;border:1.5px solid var(--brand);color:var(--brand-ink);border-radius:5px}
table{width:100%;border-collapse:collapse;font-size:14px}
caption{text-align:left;font-weight:600;padding:0 0 8px;color:var(--ink)}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
thead th{font-size:12.5px;color:var(--muted);font-weight:600;background:var(--bg)}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
details.crit{border:1px solid var(--line);border-radius:12px;margin:10px 0;background:var(--card)}
details.crit>summary{cursor:pointer;list-style:none;display:flex;flex-wrap:wrap;gap:8px 12px;align-items:center;padding:12px 14px}
details.crit>summary::-webkit-details-marker{display:none}
details.crit>summary::before{content:"\\25B8";color:var(--brand);font-size:13px}
details.crit[open]>summary::before{content:"\\25BE"}
.count{margin-left:auto;color:var(--muted);font-size:13px}
ol.items{margin:0;padding:0 14px 14px 34px}
ol.items li{padding:12px 0;border-top:1px dashed var(--line)}
.sel{font:12.5px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--bg);padding:2px 6px;border-radius:6px;word-break:break-all}
.msg{margin:6px 0}
.lbl{margin:10px 0 4px;font-size:12.5px;font-weight:600;color:var(--muted)}
pre{margin:0;padding:10px 12px;background:#f6f8fb;border:1px solid var(--line);border-left:4px solid #c53030;border-radius:8px;overflow:auto;font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-word}
pre.fix{border-left-color:#1f8a4c}
img.shot{max-width:280px;max-height:160px;border:1px solid var(--line);border-radius:8px;display:block;margin:8px 0}
.lock{border:1px dashed var(--brand);background:var(--soft)}
.lock p{margin:6px 0}
.cta{display:inline-block;margin-top:6px;background:var(--brand);color:#fff;font-weight:600;text-decoration:none;padding:8px 14px;border-radius:10px}
.cta:hover{background:var(--brand-ink);color:#fff}
.note{color:var(--muted);font-size:13.5px}
ol.top{margin:0;padding-left:22px}ol.top li{padding:6px 0}
footer{margin-top:22px;color:var(--muted);font-size:13px;display:flex;gap:12px;align-items:flex-start}
footer img{width:28px;height:28px;border-radius:6px}
@media (max-width:720px){.hero{grid-template-columns:1fr}}
.pbar{display:block;width:100%;min-width:72px;height:6px;margin-top:5px;border-radius:3px;background:#d3dcec;overflow:hidden}.pbar i{display:block;height:100%;border-radius:3px;background:var(--brand)}
.cta:focus-visible,.skip:focus-visible{outline:3px solid var(--ink);outline-offset:2px}
@media (prefers-contrast:more){:root{--muted:#2b3445;--line:#8792a3}.badge{border:1px solid currentColor}}
@media (forced-colors:active){.ring .arc,.trend rect,.trend rect.now{stroke:CanvasText;fill:CanvasText}.ring .arc{fill:none}.ring .trk{stroke:GrayText}
.sevbar span,.legend i{forced-color-adjust:none}.pbar{border:1px solid CanvasText;background:Canvas}.pbar i{background:CanvasText;forced-color-adjust:none}.badge,.lvl,.band{border:1px solid CanvasText}.cta{border:2px solid ButtonText}}
@media print{html{background:#fff}section,header.top{break-inside:avoid-page;border-color:#bbb}.skip{display:none}details.crit>summary::before{content:""}}
`;
function notesHtml(notes) {
  return (notes ?? []).filter((n) => typeof n === "string" && n.trim() !== "").slice(0, 5).map((n) => `<p class="note">${esc2(n)}</p>`).join("");
}
function sevBadge(tr3, sev) {
  const s = severityOf(sev);
  return `<span class="badge b-${s ?? "none"}">${esc2(s ? severityLabel(tr3, s) : "-")}</span>`;
}
function levelTag(tr3, level) {
  if (!level) return "";
  return `<span class="lvl" role="img" aria-label="${esc2(tr3.t("report_level_aria", { level }))}"><span aria-hidden="true">${esc2(level)}</span></span>`;
}
function prName(tr3, k) {
  return k === "P" ? tr3.t("report_pr_p") : k === "O" ? tr3.t("report_pr_o") : k === "U" ? tr3.t("report_pr_u") : tr3.t("report_pr_r");
}
function prQuestion(tr3, k) {
  return k === "P" ? tr3.t("report_pr_p_q") : k === "O" ? tr3.t("report_pr_o_q") : k === "U" ? tr3.t("report_pr_u_q") : tr3.t("report_pr_r_q");
}
function stdName(id) {
  const k = id.toLowerCase();
  if (k === "en301549") return "EN 301 549 (EAA)";
  if (k === "section508") return "Section 508";
  if (k === "ada") return "ADA Title II";
  return id;
}
function pct(tr3, n) {
  return tr3.t("report_pct", { n: tr3.fixed1(n) });
}
function head(tr3, m) {
  const meta = [tr3.dateTime(m.finishedAt), standardLabel(tr3, m.standard, m.gateLevel), m.device ? deviceLabel(tr3, m.device) : "", engineLabel(tr3, m.engineVersion)].filter(Boolean).map(esc2).join(" \xB7 ");
  return `<header class="top"><img src="${LOGO_DATA_URI}" alt="Accessfy" width="56" height="56">
<div><p class="eyebrow">${esc2(tr3.t("report_eyebrow"))}</p><h1>${esc2(tr3.t("report_h1"))}</h1>
<p class="site">${esc2(tr3.tp("report_h1_site", m.pages, { host: m.site.host }))}</p><p class="meta">${meta}</p></div></header>`;
}
function deltaLine(tr3, m) {
  const d = scoreDelta(m);
  if (!d) return "";
  const arrow = d.dir === "up" ? "\u25B2" : d.dir === "down" ? "\u25BC" : "\u25CF";
  const word = d.dir === "up" ? tr3.t("sp_delta_up") : d.dir === "down" ? tr3.t("sp_delta_down") : tr3.t("sp_delta_flat");
  const sign = d.diff > 0 ? "+" : "";
  return `<p class="delta d-${d.dir}"><b><span aria-hidden="true">${arrow} </span>${esc2(sign + tr3.fixed1(d.diff))}</b> ${esc2(word)}, ${esc2(tr3.t("sp_delta_vs", { date: tr3.date(d.prevAt) }))}</p>`;
}
function scoreCard(tr3, m) {
  if (typeof m.score !== "number") return `<div class="score"><div class="num" aria-hidden="true">-</div><div class="of">${esc2(tr3.t("report_score_none"))}</div></div>`;
  const band = scoreBand(m.score);
  const bandText = band === "high" ? tr3.t("report_band_high") : band === "mid" ? tr3.t("report_band_mid") : tr3.t("report_band_low");
  const c = 2 * Math.PI * 60;
  const on = Math.max(0, Math.min(100, m.score)) / 100 * c;
  return `<div class="score"><div class="ring" role="img" aria-label="${esc2(tr3.t("report_score_aria", { score: scoreText2(tr3, m.score) }))}">
<svg viewBox="0 0 150 150" aria-hidden="true" focusable="false"><circle class="trk" cx="75" cy="75" r="60"/><circle class="arc" cx="75" cy="75" r="60" stroke-dasharray="${on.toFixed(2)} ${c.toFixed(2)}"/></svg>
<div class="in" aria-hidden="true"><div class="num">${esc2(scoreText2(tr3, m.score))}</div><div class="of">${esc2(tr3.t("report_score_of"))}</div></div></div>
<span class="band band-${band}">${esc2(bandText)}</span>${deltaLine(tr3, m)}</div>`;
}
function trendBlock(tr3, m) {
  const pts = errorTrend(m);
  if (!pts.length) return "";
  const max = Math.max(1, ...pts.map((p) => p.errors));
  const w = 420 / pts.length;
  const bars = pts.map((p, i) => {
    const h = Math.max(2, Math.round(p.errors / max * 56));
    return `<rect${i === pts.length - 1 ? ' class="now"' : ""} x="${(i * w + 3).toFixed(1)}" y="${60 - h}" width="${Math.max(4, w - 6).toFixed(1)}" height="${h}" rx="3"/>`;
  }).join("");
  const list = pts.map((p) => `${tr3.date(p.at)}: ${tr3.num(p.errors)}`).join(", ");
  return `<div class="trend"><p>${esc2(tr3.t("sp_trend"))}</p><svg viewBox="0 0 420 64" preserveAspectRatio="none" role="img" aria-label="${esc2(tr3.t("sp_trend_aria", { n: tr3.num(pts.length), list }))}">${bars}</svg></div>`;
}
function stats(tr3, m, withReview) {
  const tiles = [
    [tr3.t("stat_pages"), tr3.num(m.pages)],
    [headlineLabel(tr3, m), tr3.num(headlineCount(m))],
    [tr3.t("stat_failed_criteria"), tr3.num(m.counts.failedCriteria)]
  ];
  if (withReview) tiles.push([tr3.t("stat_review"), tr3.num(m.counts.review)]);
  if (usesViolations(m)) tiles.push([tr3.t("stat_suggestions"), tr3.num(m.counts.practice)]);
  return `<dl class="stats">${tiles.map(([k, v]) => `<div><dt>${esc2(k)}</dt><dd>${esc2(v)}</dd></div>`).join("")}</dl>`;
}
function severityBlock(tr3, m) {
  const bs = m.counts.bySeverity;
  const total = SEVERITIES2.reduce((a, s) => a + bs[s], 0);
  const bar = total ? `<div class="sevbar" aria-hidden="true">${SEVERITIES2.filter((s) => bs[s] > 0).map((s) => `<span class="s-${s}" style="width:${(bs[s] / total * 100).toFixed(2)}%"></span>`).join("")}</div>` : "";
  const legend = `<ul class="legend" aria-hidden="true">${SEVERITIES2.map((s) => `<li><i class="s-${s}"></i>${esc2(severityLabel(tr3, s))}: ${esc2(tr3.num(bs[s]))}</li>`).join("")}</ul>`;
  const table2 = `<table><caption>${esc2(tr3.t("report_sev_title"))}</caption><thead><tr><th scope="col">${esc2(tr3.t("x_severity"))}</th><th scope="col" class="n">${esc2(tr3.t("report_col_total"))}</th></tr></thead><tbody>${SEVERITIES2.map(
    (s) => `<tr><th scope="row">${esc2(severityLabel(tr3, s))}</th><td class="n">${esc2(tr3.num(bs[s]))}</td></tr>`
  ).join("")}<tr><th scope="row">${esc2(tr3.t("report_sev_total"))}</th><td class="n">${esc2(tr3.num(total))}</td></tr></tbody></table>`;
  return `${bar}${legend}<details style="margin-top:10px"><summary>${esc2(tr3.t("report_data_table"))}</summary>${table2}</details>`;
}
function principlesSection(tr3, m) {
  const groups = criterionGroups(m.findings, headlineKinds(m));
  const reviewGroups = criterionGroups(m.findings, ["review"]);
  const rows = PRINCIPLES.map((k) => {
    const st = m.principles?.[k];
    const failed = st ? st.fail : groups.filter((g) => g.principle === k).length;
    const review = st ? st.review : reviewGroups.filter((g) => g.principle === k).length;
    const elements = groups.filter((g) => g.principle === k).reduce((a, g) => a + g.count, 0);
    const score2 = st && typeof st.score === "number" ? `${tr3.fixed1(st.score)} ${tr3.t("report_pr_score_of")}` : "-";
    const bar = st && typeof st.score === "number" ? `<span class="pbar" aria-hidden="true"><i style="width:${Math.max(0, Math.min(100, st.score)).toFixed(1)}%"></i></span>` : "";
    return `<tr><th scope="row">${esc2(prName(tr3, k))}<div class="note">${esc2(prQuestion(tr3, k))}</div></th><td class="n">${esc2(score2)}${bar}</td><td class="n">${esc2(tr3.num(failed))}</td><td class="n">${esc2(tr3.num(review))}</td><td class="n">${esc2(tr3.num(elements))}</td></tr>`;
  }).join("");
  return `<section aria-labelledby="h-ilkeler"><h2 id="h-ilkeler">${esc2(tr3.t("report_principles_title"))}</h2><p class="intro">${esc2(tr3.t("report_principles_intro"))}</p>
<table><caption>${esc2(tr3.t("report_principles_title"))}</caption><thead><tr><th scope="col">${esc2(tr3.t("report_col_principle"))}</th><th scope="col" class="n">${esc2(tr3.t("stat_score"))}</th><th scope="col" class="n">${esc2(tr3.t("report_pr_failed"))}</th><th scope="col" class="n">${esc2(tr3.t("report_pr_review"))}</th><th scope="col" class="n">${esc2(tr3.t("report_pr_elements"))}</th></tr></thead><tbody>${rows}</tbody></table></section>`;
}
function standardsSection(tr3, m) {
  const body = m.standards?.length ? `<p class="intro">${esc2(tr3.t("report_std_engine_summary"))}</p><table><caption>${esc2(tr3.t("report_std_title"))}</caption><thead><tr>
<th scope="col">${esc2(tr3.t("report_col_standard"))}</th><th scope="col">${esc2(tr3.t("report_col_basis"))}</th><th scope="col" class="n">${esc2(tr3.t("report_col_applicable"))}</th>
<th scope="col" class="n">${esc2(tr3.t("report_status_pass"))}</th><th scope="col" class="n">${esc2(tr3.t("report_status_fail"))}</th><th scope="col" class="n">${esc2(tr3.t("report_status_rev"))}</th><th scope="col" class="n">${esc2(tr3.t("report_col_pct"))}</th></tr></thead><tbody>${m.standards.map(
    (s) => `<tr><th scope="row">${esc2(stdName(s.id))}</th><td>${esc2(s.basis)}</td><td class="n">${esc2(tr3.num(s.applicable))}</td><td class="n">${esc2(tr3.num(s.pass))}</td><td class="n">${esc2(tr3.num(s.fail))}</td><td class="n">${esc2(tr3.num(s.review))}</td><td class="n">${esc2(typeof s.pct === "number" ? pct(tr3, s.pct) : tr3.t("report_std_pct_none"))}</td></tr>`
  ).join("")}</tbody></table>` : `<p class="intro">${esc2(tr3.t("report_std_none"))}</p>`;
  return `<section aria-labelledby="h-std"><h2 id="h-std">${esc2(tr3.t("report_std_title"))}</h2>${body}</section>`;
}
function instance(tr3, f, multiPage) {
  const parts = [];
  const shot = safeImg(f.element?.screenshot ?? f.screenshot);
  if (shot) parts.push(`<img class="shot" src="${shot}" alt="${esc2(tr3.t("report_shot_alt", { selector: f.selector }))}">`);
  if (f.selector) parts.push(`<code class="sel">${esc2(f.selector)}</code>`);
  const msg = findingMessage(f);
  if (msg) parts.push(`<p class="msg">${esc2(msg)}</p>`);
  if (multiPage && f.pageUrl) {
    const href = safeHref(f.pageUrl);
    parts.push(`<p class="note">${esc2(tr3.t("x_page"))}: ${href ? `<a href="${esc2(href)}">${esc2(f.pageUrl)}</a>` : esc2(f.pageUrl)}</p>`);
  }
  const html = failingHtml(f);
  if (html) parts.push(`<p class="lbl">${esc2(tr3.t("report_code_failing"))}</p><pre><code>${esc2(html)}</code></pre>`);
  parts.push(fixHtml(tr3, f));
  if (f.fix?.css) parts.push(`<p class="lbl">${esc2(tr3.t("report_code_css"))}</p><pre class="fix"><code>${esc2(f.fix.css)}</code></pre>`);
  if (f.remediation) parts.push(`<p class="lbl">${esc2(tr3.t("report_how_to_fix"))}</p><p class="msg">${esc2(f.remediation)}</p>`);
  return `<li>${parts.join("")}</li>`;
}
function fixHtml(tr3, f) {
  const code = fixCode(f);
  if (code) return `<p class="lbl">${esc2(fixLabel(tr3, f))}</p><pre class="fix"><code>${esc2(code)}</code></pre>`;
  const how = fixHowto(tr3, f);
  if (!how) return "";
  const href = safeHref(how.url);
  return `<p class="lbl">${esc2(fixLabel(tr3, f))}</p><p class="msg">${esc2(how.text)}${href ? ` <a href="${esc2(href)}">${esc2(tr3.t("rk_fix_howto_link"))}</a>` : ""}</p>`;
}
function summaryFixesSection(tr3, m) {
  const list = summaryFixFindings(m);
  if (!list.length) return "";
  const label = fixLabel(tr3, list[0]);
  const items = list.map((f) => {
    const crit = /^[1-4]\.\d+\.\d+$/.test(f.criterion) ? f.criterion : "";
    const title = crit ? `${crit} ${scTitleIn(crit, tr3.lang) || crit}` : tr3.t("kind_practice");
    return `<li><strong>${esc2(title)}</strong> ${sevBadge(tr3, severityOf(f.severity))}${fixHtml(tr3, f)}</li>`;
  }).join("");
  return `<section aria-labelledby="h-duzeltme"><h2 id="h-duzeltme">${esc2(label)} \xB7 ${esc2(tr3.num(list.length))}</h2><ol class="items">${items}</ol></section>`;
}
function groupBlock(tr3, g, multiPage, open) {
  const name = scTitleIn(g.criterion, tr3.lang) || g.criterion;
  const link = safeHref(understandingUrl(g.criterion));
  const lockedLine = g.locked ? `<p class="note" style="padding:0 14px">${esc2(tr3.tp("lock_count", g.locked))} \xB7 ${esc2(tr3.t("lock_cta_details"))}</p>` : "";
  return `<details class="crit"${open ? " open" : ""}><summary><h3>${esc2(`${g.criterion} ${name}`)}</h3>${levelTag(tr3, scLevel(g.criterion))}${sevBadge(tr3, g.severity)}<span class="count">${esc2(tr3.tp("report_elements", g.count))}</span></summary>
${link ? `<p class="note" style="padding:0 14px;margin:0 0 4px"><a href="${esc2(link)}">${esc2(tr3.t("report_wcag_link"))}</a></p>` : ""}${lockedLine}
${g.items.length ? `<ol class="items">${g.items.map((f) => instance(tr3, f, multiPage)).join("")}</ol>` : ""}</details>`;
}
function issuesSection(tr3, m, id, kinds, title, intro, empty) {
  const groups = criterionGroups(m.findings, kinds);
  const multi = m.pages > 1;
  const loose = m.findings.filter((f) => f.locked !== true && kinds.includes(issueKind(f)) && !/^[1-4]\.\d+\.\d+$/.test(f.criterion));
  if (!groups.length && !loose.length) {
    if (empty === null) return "";
    return `<section aria-labelledby="h-${id}"><h2 id="h-${id}">${esc2(title)}</h2><p class="intro">${esc2(empty)}</p></section>`;
  }
  const looseBlock = loose.length ? `<details class="crit"><summary><h3>${esc2(tr3.t("kind_practice"))}</h3><span class="count">${esc2(tr3.tp("report_elements", loose.length))}</span></summary><ol class="items">${loose.map((f) => instance(tr3, f, multi)).join("")}</ol></details>` : "";
  return `<section aria-labelledby="h-${id}"><h2 id="h-${id}">${esc2(title)}</h2><p class="intro">${esc2(intro)}</p>${groups.map((g, i) => groupBlock(tr3, g, multi, i < 3)).join("")}${looseBlock}</section>`;
}
function lockSection(tr3, m, upgradeUrl) {
  const ls = lockSummary(m.findings);
  if (!ls) return "";
  const rows = SEVERITIES2.filter((s) => ls.bySeverity[s] > 0).map((s) => `<tr><th scope="row">${sevBadge(tr3, s)}</th><td class="n">${esc2(tr3.num(ls.bySeverity[s]))}</td></tr>`).join("");
  const href = safeHref(upgradeUrl) ?? PRICING_URL;
  return `<section class="lock" aria-labelledby="h-kilit"><h2 id="h-kilit">${esc2(tr3.t("lock_locked"))} \xB7 ${esc2(tr3.tp("lock_count", ls.locked))}</h2>
<p>${esc2(tr3.t("lock_counter", { open: tr3.num(ls.detailed), total: tr3.num(ls.total) }))}</p>
<table><caption>${esc2(tr3.t("lock_locked"))}</caption><thead><tr><th scope="col">${esc2(tr3.t("x_severity"))}</th><th scope="col" class="n">${esc2(tr3.t("report_col_total"))}</th></tr></thead><tbody>${rows}</tbody></table>
<p>${esc2(tr3.t("lock_cta_details"))}: <a href="${esc2(href)}">${esc2(href)}</a></p></section>`;
}
function pagesSection(tr3, m) {
  const list = m.pageList ?? [];
  if (list.length < 2) return "";
  const rows = list.map((p) => {
    const href = safeHref(p.url);
    const url = href ? `<a href="${esc2(href)}">${esc2(p.url)}</a>` : esc2(p.url);
    return `<tr><th scope="row">${url}${p.summary ? ` <span class="badge b-none">${esc2(tr3.t("summary_page_tag"))}</span>` : ""}</th><td class="n">${esc2(scoreText2(tr3, p.score))}</td><td class="n">${esc2(p.errors ?? "-")}</td><td class="n">${esc2(p.review ?? "-")}</td></tr>`;
  }).join("");
  return `<section aria-labelledby="h-sayfalar"><h2 id="h-sayfalar">${esc2(tr3.t("report_pages_title"))}</h2><table><caption>${esc2(tr3.t("report_pages_title"))}</caption><thead><tr><th scope="col">${esc2(tr3.t("x_page"))}</th><th scope="col" class="n">${esc2(tr3.t("stat_score"))}</th><th scope="col" class="n">${esc2(tr3.t("stat_errors"))}</th><th scope="col" class="n">${esc2(tr3.t("stat_review"))}</th></tr></thead><tbody>${rows}</tbody></table></section>`;
}
function foot(tr3, m) {
  return `<footer><img src="${LOGO_DATA_URI}" alt="" width="28" height="28"><div><p style="margin:0">${esc2(tr3.t("report_note_disclaimer"))}</p><p style="margin:4px 0 0">${esc2(tr3.t("report_fact_engine"))}: ${esc2(engineLabel(tr3, m.engineVersion))}</p></div></footer>`;
}
function page(tr3, m, body) {
  return `<!doctype html>
<html lang="${tr3.lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light"><meta name="generator" content="Accessfy report-kit">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'">
<title>${esc2(tr3.t("report_doc_title_host", { host: m.site.host }))}</title><style>${CSS}</style></head>
<body><a class="skip" href="#rapor">${esc2(tr3.t("report_skip"))}</a><div class="wrap">${head(tr3, m)}<main id="rapor" tabindex="-1">${body}</main>${foot(tr3, m)}</div></body></html>
`;
}
function toHtmlFull(m, opts) {
  const tr3 = translator(opts.lang);
  const summary = `<section aria-labelledby="h-ozet"><h2 id="h-ozet">${esc2(tr3.t("report_eyebrow"))}</h2><div class="hero">${scoreCard(tr3, m)}<div>${stats(tr3, m, true)}${severityBlock(tr3, m)}${trendBlock(tr3, m)}</div></div>
<p class="note">${esc2(tr3.t("report_calm_note"))}</p>${notesHtml(opts.notes)}</section>`;
  const body = [
    summary,
    principlesSection(tr3, m),
    standardsSection(tr3, m),
    issuesSection(tr3, m, "sorunlar", headlineKinds(m).filter((k) => k === "error"), tr3.t("report_issues_title"), tr3.t("report_issues_intro"), tr3.t("report_no_errors")),
    lockSection(tr3, m, opts.upgradeUrl ?? PRICING_URL),
    issuesSection(tr3, m, "inceleme", ["review"], tr3.t("report_review_title"), tr3.t("report_review_intro"), null),
    issuesSection(tr3, m, "ucuncu", ["third"], tr3.t("report_third_title"), tr3.t("report_third_intro"), null),
    issuesSection(tr3, m, "oneri", ["practice"], tr3.t("report_practice_title"), tr3.t("report_practice_intro"), null),
    pagesSection(tr3, m)
  ].join("\n");
  return page(tr3, m, body);
}
function toHtmlSummary(m, opts) {
  const tr3 = translator(opts.lang);
  const x = summaryExport(tr3, m);
  const href = safeHref(opts.upgradeUrl ?? PRICING_URL) ?? PRICING_URL;
  const facts = `<table><caption>${esc2(tr3.t("export_summary_title"))}</caption><thead><tr><th scope="col">${esc2(tr3.t("x_field"))}</th><th scope="col">${esc2(tr3.t("x_value"))}</th></tr></thead><tbody>${x.rows.map(([k, v]) => `<tr><th scope="row">${esc2(k)}</th><td>${esc2(typeof v === "number" ? tr3.num(v) : v)}</td></tr>`).join("")}</tbody></table>`;
  const top = x.top.length ? `<ol class="top">${x.top.map((f) => `<li><strong>${esc2(f.criterion)}</strong> ${esc2(f.title)} ${sevBadge(tr3, f.severityKey)}</li>`).join("")}</ol>` : `<p class="intro">${esc2(tr3.t("report_no_errors"))}</p>`;
  const body = `<section aria-labelledby="h-ozet"><h2 id="h-ozet">${esc2(tr3.t("export_summary_title"))}</h2><div class="hero">${scoreCard(tr3, m)}<div>${stats(tr3, m, false)}</div></div>${notesHtml(opts.notes)}</section>
<section aria-labelledby="h-ilk"><h2 id="h-ilk">${esc2(topTitle(tr3, x.top.length))}</h2>${top}</section>
${summaryFixesSection(tr3, m)}
<section aria-labelledby="h-veri"><h2 id="h-veri">${esc2(tr3.t("report_data_table"))}</h2>${facts}</section>
<section class="lock" aria-labelledby="h-yukselt"><h2 id="h-yukselt">${esc2(tr3.t("lock_cta_upgrade"))}</h2><p>${esc2(summaryNote(tr3, x.top.length))}</p><a class="cta" href="${esc2(href)}">${esc2(tr3.t("lock_cta_upgrade"))}</a></section>`;
  return page(tr3, m, body);
}

// ../mcp-server/src/vendor/report-kit/json.ts
var SUMMARY_SCHEMA = "accessfy.report-summary";
function summaryFixes(m, lang) {
  const tr3 = translator(lang);
  return summaryFixFindings(m).map((f) => {
    const crit = /^[1-4]\.\d+\.\d+$/.test(f.criterion) ? f.criterion : "";
    const code = f.fix?.code || f.fix_code || "";
    const how = code ? null : fixHowto(tr3, f);
    return {
      criterion: crit,
      title: crit ? scTitleIn(crit, tr3.lang) || crit : tr3.t("kind_practice"),
      severity: severityOf(f.severity),
      template: f.fix?.template === true,
      ...code ? { code } : {},
      ...how ? { howto: how.text, url: how.url } : {}
    };
  });
}
function toJsonFull(m) {
  return `${JSON.stringify(m, null, 2)}
`;
}
function summaryDoc(m, lang) {
  const tr3 = translator(lang);
  const x = summaryExport(tr3, m);
  const fixes = summaryFixes(m, lang);
  return {
    schema: SUMMARY_SCHEMA,
    schemaVersion: 1,
    exportMode: "summary",
    site: m.site,
    finishedAt: m.finishedAt,
    standard: m.standard,
    score: m.score,
    pages: m.pages,
    counts: m.counts,
    top: x.top.map((t) => ({ criterion: t.criterion, title: t.title, severity: t.severityKey })),
    ...fixes.length ? { fixes } : {},
    note: summaryNote(tr3, x.top.length)
  };
}
function toJsonSummary(m, lang) {
  return `${JSON.stringify(summaryDoc(m, lang), null, 2)}
`;
}

// ../mcp-server/src/vendor/report-kit/markdown.ts
var cell = (s) => String(s ?? "").replace(/\r?\n/g, " ").replace(/\|/g, "\\|");
function scoreBar2(score2) {
  if (typeof score2 !== "number" || !Number.isFinite(score2)) return "";
  const full = Math.max(0, Math.min(10, Math.round(score2 / 10)));
  return `${"\u2588".repeat(full)}${"\u2591".repeat(10 - full)}`;
}
function notesMd(notes) {
  const list = (notes ?? []).filter((n) => typeof n === "string" && n.trim() !== "").slice(0, 5);
  return list.length ? [...list.map((n) => `_${n.replace(/\r?\n/g, " ").replace(/([_*`\\])/g, "\\$1")}_`), ""] : [];
}
function header(tr3, m) {
  const band = typeof m.score === "number" ? scoreBand(m.score) : null;
  const bandText = band === "high" ? tr3.t("report_band_high") : band === "mid" ? tr3.t("report_band_mid") : band === "low" ? tr3.t("report_band_low") : "";
  const scoreLine = typeof m.score === "number" ? `**${tr3.t("stat_score")}: ${scoreText2(tr3, m.score)} / 100** \`${scoreBar2(m.score)}\` ${bandText}` : `**${tr3.t("stat_score")}:** ${tr3.t("report_score_none")}`;
  const d = scoreDelta(m);
  const deltaLine2 = d ? `${d.dir === "up" ? "\u25B2" : d.dir === "down" ? "\u25BC" : "\u25CF"} ${d.diff > 0 ? "+" : ""}${tr3.fixed1(d.diff)} ${d.dir === "up" ? tr3.t("sp_delta_up") : d.dir === "down" ? tr3.t("sp_delta_down") : tr3.t("sp_delta_flat")}, ${tr3.t("sp_delta_vs", { date: tr3.date(d.prevAt) })}` : "";
  const trend = errorTrend(m);
  const trendLine = trend.length ? `${tr3.t("sp_trend")}: ${trend.map((p) => `${tr3.date(p.at)} ${tr3.num(p.errors)}`).join(" \u2192 ")}` : "";
  return [
    `## ${tr3.t("report_h1")}: ${m.site.host}`,
    "",
    `${m.site.startUrl} \xB7 ${standardLabel(tr3, m.standard, m.gateLevel)} \xB7 ${tr3.dateTime(m.finishedAt)}`,
    "",
    scoreLine,
    "",
    ...deltaLine2 ? [deltaLine2, ""] : [],
    ...trendLine ? [trendLine, ""] : []
  ];
}
function countsTable(tr3, m, withReview) {
  const cols = [
    [tr3.t("stat_pages"), m.pages],
    [headlineLabel(tr3, m), headlineCount(m)],
    [tr3.t("stat_failed_criteria"), m.counts.failedCriteria]
  ];
  if (withReview) cols.push([tr3.t("stat_review"), m.counts.review]);
  if (usesViolations(m)) cols.push([tr3.t("stat_suggestions"), m.counts.practice]);
  return [`| ${cols.map(([k]) => cell(k)).join(" | ")} |`, `|${cols.map(() => "---:").join("|")}|`, `| ${cols.map(([, v]) => tr3.num(v)).join(" | ")} |`, ""];
}
function codeSpan(s) {
  const one = s.replace(/\r?\n/g, " ");
  const run = Math.max(0, ...[...one.matchAll(/`+/g)].map((m) => m[0].length));
  const tick = "`".repeat(run + 1);
  return run ? `${tick} ${one} ${tick}` : `${tick}${one}${tick}`;
}
function codeBlock(code, lang) {
  const run = Math.max(0, ...[...code.matchAll(/`+/g)].map((m) => m[0].length));
  const fence2 = "`".repeat(Math.max(3, run + 1));
  return [`${fence2}${lang}`, code, fence2];
}
function fixesMd(tr3, m, withSelector) {
  const list = withSelector ? fixedFindings(m) : summaryFixFindings(m);
  if (!list.length) return [];
  const out = [`### ${fixLabel(tr3, list[0])} \xB7 ${tr3.num(list.length)}`, ""];
  for (const f of list) {
    const crit = /^[1-4]\.\d+\.\d+$/.test(f.criterion) ? f.criterion : "";
    const title = crit ? `${crit} ${scTitleIn(crit, tr3.lang) || crit}` : tr3.t("kind_practice");
    out.push(`**${cell(title)}** \xB7 ${severityLabel(tr3, String(f.severity))}${withSelector && f.selector ? ` \xB7 ${codeSpan(f.selector)}` : ""}`, "");
    const code = fixCode(f);
    if (code) out.push(...codeBlock(code, f.fix?.kind === "code" ? "html" : ""), "");
    else {
      const how = fixHowto(tr3, f);
      if (how) out.push(`${how.text} [${tr3.t("rk_fix_howto_link")}](${how.url})`, "");
    }
  }
  return out;
}
function disclaimer(tr3) {
  return ["---", `_${tr3.t("report_note_disclaimer")}_`, ""];
}
function toMarkdownFull(m, opts) {
  const tr3 = translator(opts.lang);
  const out = [...header(tr3, m), ...notesMd(opts.notes), ...countsTable(tr3, m, true)];
  out.push(`**${tr3.t("report_sev_title")}:** ${SEVERITIES2.map((s) => `${severityLabel(tr3, s)} ${tr3.num(m.counts.bySeverity[s])}`).join(" \xB7 ")}`, "");
  const groups = criterionGroups(m.findings, headlineKinds(m)).slice(0, SUMMARY_TOP);
  if (groups.length) {
    const sx = summaryExport(tr3, m);
    out.push(`### ${topTitle(tr3, groups.length)}`, "");
    out.push(`| ${tr3.t("x_criterion")} | ${tr3.t("x_criterion_title")} | ${tr3.t("x_severity")} | ${tr3.t("report_col_elements")} |`, "|---|---|---|---:|");
    groups.forEach((g, i) => {
      const t = sx.top[i];
      out.push(`| ${cell(g.criterion)} | ${cell(t?.title ?? g.criterion)} | ${cell(t?.severity ?? "-")} | ${tr3.num(g.count)} |`);
    });
    out.push("");
  } else out.push(tr3.t("report_no_errors"), "");
  out.push(...fixesMd(tr3, m, true));
  const ls = lockSummary(m.findings);
  if (ls) {
    const sev = SEVERITIES2.filter((s) => ls.bySeverity[s] > 0).map((s) => `${severityLabel(tr3, s)} ${tr3.num(ls.bySeverity[s])}`).join(" \xB7 ");
    out.push(
      `**${tr3.t("lock_locked")} \xB7 ${tr3.tp("lock_count", ls.locked)}** (${sev || "-"}). ${tr3.t("lock_counter", { open: tr3.num(ls.detailed), total: tr3.num(ls.total) })}.`,
      `${tr3.t("lock_cta_details")}: ${opts.upgradeUrl ?? PRICING_URL}`,
      ""
    );
  }
  if (m.counts.review > 0) out.push(`**${tr3.t("report_review_title")}:** ${tr3.num(m.counts.review)}. ${tr3.t("report_review_intro")}`, "");
  out.push(...disclaimer(tr3));
  return out.join("\n");
}
function toMarkdownSummary(m, opts) {
  const tr3 = translator(opts.lang);
  const x = summaryExport(tr3, m);
  const out = [...header(tr3, m), ...notesMd(opts.notes), ...countsTable(tr3, m, false)];
  out.push(`### ${topTitle(tr3, x.top.length)}`, "");
  if (x.top.length) {
    out.push(`| ${tr3.t("x_criterion")} | ${tr3.t("x_criterion_title")} | ${tr3.t("x_severity")} |`, "|---|---|---|");
    for (const f of x.top) out.push(`| ${cell(f.criterion)} | ${cell(f.title)} | ${cell(f.severity)} |`);
  } else out.push(tr3.t("report_no_errors"));
  out.push("", ...fixesMd(tr3, m, false));
  out.push(`${summaryNote(tr3, x.top.length)} ${opts.upgradeUrl ?? PRICING_URL}`, "", ...disclaimer(tr3));
  return out.join("\n");
}

// ../mcp-server/src/vendor/report-kit/sarif.ts
var SARIF_SCHEMA2 = "https://json.schemastore.org/sarif-2.1.0.json";
var LOCKED_RULE_ID = "accessfy/locked";
function sarifLevel(sev) {
  const s = severityOf(sev);
  return s === "critical" || s === "serious" ? "error" : "warning";
}
function sarifResultLevel(kind, sev) {
  return kind === "practice" || kind === "third" ? "note" : sarifLevel(sev);
}
function ruleIdOf(f) {
  return `${/^[1-4]\.\d+\.\d+$/.test(f.criterion) ? f.criterion : "best-practice"}/${f.ruleId || "rule"}`;
}
function location2(loc, selector) {
  const region = { startLine: Math.max(1, Math.floor(loc.startLine ?? 1)) };
  if (typeof loc.startColumn === "number") region.startColumn = Math.max(1, Math.floor(loc.startColumn));
  if (typeof loc.endColumn === "number") region.endColumn = Math.max(1, Math.floor(loc.endColumn));
  return {
    physicalLocation: { artifactLocation: { uri: loc.uri }, region },
    ...selector ? { logicalLocations: [{ fullyQualifiedName: selector, kind: "element" }] } : {}
  };
}
function wcagRule(tr3, id, criterion, ruleName, sev, level0) {
  const crit = /^[1-4]\.\d+\.\d+$/.test(criterion) ? criterion : "";
  const title = crit ? `WCAG ${crit} ${scTitleEn(crit)}`.trim() : tr3.t("kind_practice");
  const level = crit ? scLevel(crit) : "";
  return {
    id,
    name: ruleName || id,
    shortDescription: { text: title },
    ...crit ? { helpUri: understandingUrl(crit) } : {},
    defaultConfiguration: { level: level0 ?? sarifLevel(sev) },
    properties: { tags: ["accessibility", "wcag", ...crit ? [`wcag-${crit}`] : ["best-practice"], ...level ? [`wcag-${level.toLowerCase()}`] : []], ...crit ? { criterion: crit } : {}, ...level ? { level } : {} }
  };
}
function baseLog(m, opts, mode) {
  return {
    $schema: SARIF_SCHEMA2,
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "Accessfy", informationUri: "https://accessfy.ai", ...opts.toolVersion ? { version: opts.toolVersion } : {}, rules: [] } },
        results: [],
        properties: {
          accessfy: {
            schema: m.schema,
            exportMode: mode,
            site: m.site.startUrl,
            standard: m.standard,
            score: m.score,
            pages: m.pages,
            count: headlineCount(m),
            // Tek tanım (12.12): errors = ihlal (count ile aynı); öneriler ayrı.
            errors: m.counts.errors,
            suggestions: m.counts.practice,
            failedCriteria: m.counts.failedCriteria,
            review: m.counts.review,
            bySeverity: m.counts.bySeverity,
            ...m.engineVersion ? { engineVersion: m.engineVersion } : {}
          }
        }
      }
    ]
  };
}
function lockedNotification(tr3, m, run) {
  const ls = lockSummary(m.findings);
  if (!ls) return;
  const bySeverity2 = {};
  for (const s of SEVERITIES2) if (ls.bySeverity[s] > 0) bySeverity2[s] = ls.bySeverity[s];
  if (ls.unknownSeverity) bySeverity2.unknown = ls.unknownSeverity;
  const sev = SEVERITIES2.filter((s) => ls.bySeverity[s] > 0).map((s) => `${severityLabel(tr3, s)} ${tr3.num(ls.bySeverity[s])}`).join(" \xB7 ");
  run.tool.driver.notifications = [{
    id: LOCKED_RULE_ID,
    name: "locked",
    shortDescription: { text: tr3.t("lock_locked") },
    helpUri: "https://accessfy.ai/pricing",
    defaultConfiguration: { level: "note" }
  }];
  run.invocations = [{
    executionSuccessful: true,
    toolExecutionNotifications: [{
      descriptor: { id: LOCKED_RULE_ID, index: 0 },
      level: "note",
      message: { text: `${tr3.tp("lock_count", ls.locked)}${sev ? ` (${sev})` : ""}: ${tr3.t("rk_locked_detail")}` },
      locations: [location2({ uri: m.site.startUrl })],
      properties: { locked: true, count: ls.locked, bySeverity: bySeverity2 }
    }]
  }];
}
function toSarifFull(m, opts) {
  const tr3 = translator(opts.lang);
  const log = baseLog(m, opts, "full");
  const run = log.runs[0];
  const ruleIndex = /* @__PURE__ */ new Map();
  const ruleFor = (id, make) => {
    let i = ruleIndex.get(id);
    if (i === void 0) {
      i = run.tool.driver.rules.length;
      run.tool.driver.rules.push(make());
      ruleIndex.set(id, i);
    }
    return i;
  };
  for (const f of m.findings) {
    if (isLocked(f)) continue;
    const id = ruleIdOf(f);
    const kind = issueKind(f);
    const level = sarifResultLevel(kind, f.severity);
    const idx = ruleFor(id, () => wcagRule(tr3, id, f.criterion, f.ruleId, f.severity, level));
    const loc = opts.locate?.(f) ?? { uri: f.pageUrl || m.site.startUrl };
    const how = fixHowto(tr3, f);
    const text = [findingMessage(f), f.remediation ? `${tr3.t("report_how_to_fix")}: ${f.remediation}` : ""].filter(Boolean).join("\n");
    run.results.push({
      ruleId: id,
      ruleIndex: idx,
      level,
      message: { text: text || id },
      locations: [location2(loc, f.selector || void 0)],
      partialFingerprints: { "accessfy/v1": fnv1a(`${id}|${f.pageUrl}|${f.selector}`) },
      properties: {
        severity: String(f.severity),
        issueKind: kind,
        ...f.criterion ? { criterion: f.criterion } : {},
        ...f.level ? { level: f.level } : {},
        confidence: f.confidence,
        pageUrl: f.pageUrl,
        ...f.selector ? { selector: f.selector } : {},
        ...f.fix?.code || f.fix_code ? { fixCode: f.fix?.code || f.fix_code } : {},
        ...how ? { fixHowTo: how.text, fixHowToUrl: how.url } : {},
        ...(f.fix?.code || f.fix_code || how) && f.fix?.template === true ? { fixTemplate: true } : {}
      }
    });
  }
  lockedNotification(tr3, m, run);
  return relativizeWebUris(log);
}
function toSarifSummary(m, opts) {
  const tr3 = translator(opts.lang);
  const log = baseLog(m, opts, "summary");
  const run = log.runs[0];
  const x = summaryExport(tr3, m);
  x.top.forEach((f, i) => {
    run.tool.driver.rules.push(wcagRule(tr3, f.criterion, f.criterion, f.criterion, f.severityKey));
    run.results.push({
      ruleId: f.criterion,
      ruleIndex: i,
      level: sarifLevel(f.severityKey),
      message: { text: `${f.criterion} ${f.title} \xB7 ${f.severity}` },
      locations: [location2({ uri: m.site.startUrl })],
      partialFingerprints: { "accessfy/v1": fnv1a(`summary|${m.site.startUrl}|${f.criterion}`) },
      properties: { severity: f.severityKey ?? "", criterion: f.criterion, summary: true }
    });
  });
  const acc = run.properties.accessfy;
  const fixes = summaryDoc(m, opts.lang).fixes;
  if (fixes?.length) acc.fixes = fixes;
  acc.note = summaryNote(tr3, x.top.length);
  return relativizeWebUris(log);
}

// ../mcp-server/src/vendor/report-kit/render.ts
var MIME = {
  xlsx: XLSX_MIME,
  html: "text/html; charset=utf-8",
  sarif: "application/sarif+json",
  md: "text/markdown; charset=utf-8",
  json: "application/json"
};
var EXT = { xlsx: "xlsx", html: "html", sarif: "sarif", md: "md", json: "json" };
function reportFilename(m, format, mode) {
  const d = new Date(m.finishedAt);
  const p = (n) => String(n).padStart(2, "0");
  const stamp = Number.isNaN(d.getTime()) ? "unknown" : `${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}-${p(d.getUTCHours())}${p(d.getUTCMinutes())}`;
  return `accessfy-${m.site.host.replace(/[^a-z0-9.-]/gi, "_")}-${stamp}${mode === "summary" ? "-summary" : ""}.${EXT[format]}`;
}
function renderReport(m, opts) {
  if (opts.exportMode !== "summary" && opts.exportMode !== "full") return signupRequired(opts.lang);
  const mode = opts.exportMode;
  const filename = reportFilename(m, opts.format, mode);
  if (opts.format === "xlsx") {
    return { ok: true, mode, filename, mime: MIME.xlsx, text: null, bytes: toXlsx(m, mode, { lang: opts.lang, date: opts.date }) };
  }
  let text;
  switch (opts.format) {
    case "html":
      text = mode === "full" ? toHtmlFull(m, opts) : toHtmlSummary(m, opts);
      break;
    case "sarif":
      text = `${JSON.stringify(mode === "full" ? toSarifFull(m, opts) : toSarifSummary(m, opts), null, 2)}
`;
      break;
    case "md":
      text = mode === "full" ? toMarkdownFull(m, opts) : toMarkdownSummary(m, opts);
      break;
    default:
      text = mode === "full" ? toJsonFull(m) : toJsonSummary(m, opts.lang);
  }
  return { ok: true, mode, filename, mime: MIME[opts.format], text, bytes: utf8(text) };
}

// ../mcp-server/src/vendor/report-kit/server-client.ts
var SERVER_REPORT_PATH = "/api/audits/export/report";
var DEFAULT_BASE_URL = "https://accessfy.ai";
function filenameOf(disposition, fallback) {
  const m = /filename="([^"]+)"/.exec(disposition ?? "");
  const name = m?.[1] ?? "";
  return /^[\w.@()+ -]{1,180}$/.test(name) ? name : fallback;
}
async function fetchServerReport(req) {
  const f = req.fetch ?? globalThis.fetch;
  if (!f) return { ok: false, status: 0, code: "fetch_unavailable", message: "fetch is not available in this runtime", retryAfter: null };
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(req.auditId)) return { ok: false, status: 0, code: "invalid_input", message: "auditId", retryAfter: null };
  const base = (req.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
  if (!/^https:\/\//i.test(base) && !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(base)) {
    return { ok: false, status: 0, code: "insecure_base_url", message: "baseUrl must be https", retryAfter: null };
  }
  let res;
  try {
    res = await f(`${base}${SERVER_REPORT_PATH}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/pdf, application/vnd.openxmlformats-officedocument.spreadsheetml.sheet, application/json", Authorization: `Bearer ${req.apiKey}` },
      body: JSON.stringify({ auditId: req.auditId, format: req.format, ...req.language ? { language: req.language } : {} }),
      redirect: "error",
      ...req.signal ? { signal: req.signal } : {}
    });
  } catch (err) {
    const name = err instanceof Error ? err.name : "Error";
    return { ok: false, status: 0, code: name === "AbortError" || name === "TimeoutError" ? "aborted" : "network_error", message: name, retryAfter: null };
  }
  const retry = Number(res.headers.get("retry-after") ?? "");
  if (!res.ok) {
    let code = `http_${res.status}`;
    let message = "";
    try {
      const body = JSON.parse(await res.text());
      code = typeof body.code === "string" ? body.code : typeof body.error === "string" ? body.error : code;
      message = typeof body.message === "string" ? body.message : "";
    } catch {
    }
    return { ok: false, status: res.status, code, message, retryAfter: Number.isFinite(retry) && retry > 0 ? retry : null };
  }
  const modeRaw = res.headers.get("x-export-mode");
  const mime = res.headers.get("content-type") ?? (req.format === "pdf" ? "application/pdf" : "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
  return {
    ok: true,
    bytes: new Uint8Array(await res.arrayBuffer()),
    filename: filenameOf(res.headers.get("content-disposition"), `accessfy-${req.auditId}.${req.format}`),
    mime,
    mode: modeRaw === "summary" || modeRaw === "full" ? modeRaw : null
  };
}

// ../mcp-server/src/run-reports.ts
var REPORT_FORMATS = ["pdf", "xlsx", "html", "sarif", "md", "json"];
var ReportError = class extends Error {
  constructor(message, exitCode) {
    super(message);
    this.exitCode = exitCode;
    this.name = "ReportError";
  }
};
function parseReportFormats(raw) {
  const out = [];
  for (const part of raw.split(",").map((p) => p.trim().toLowerCase()).filter(Boolean)) {
    if (!REPORT_FORMATS.includes(part)) {
      throw new ReportError(
        tr2({
          en: `Unknown report format "${part}". Use one or more of: ${REPORT_FORMATS.join(", ")} (for example --report md,sarif).`,
          tr: `Bilinmeyen rapor bi\xE7imi "${part}". \u015Eunlardan birini ya da birka\xE7\u0131n\u0131 kullan\u0131n: ${REPORT_FORMATS.join(", ")} (\xF6r. --report md,sarif).`,
          nl: `Onbekende rapportindeling "${part}". Gebruik een of meer van: ${REPORT_FORMATS.join(", ")} (bijvoorbeeld --report md,sarif).`
        }),
        2
      );
    }
    if (!out.includes(part)) out.push(part);
  }
  if (out.length === 0) {
    throw new ReportError(tr2({ en: "--report needs at least one format, for example --report html.", tr: "--report en az bir bi\xE7im ister, \xF6r. --report html.", nl: "--report vereist ten minste \xE9\xE9n indeling, bijvoorbeeld --report html." }), 2);
  }
  return out;
}
var SCAN_STANDARD = "WCAG2AAA";
var isRec4 = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
function modelOf(page2, level, finishedAt) {
  if (!isRec4(page2.data)) return null;
  const d = page2.data;
  if (typeof d.score !== "number" || !Number.isFinite(d.score)) return null;
  const report = isToolAuditReport(d.report) ? d.report : null;
  const auditId = typeof d.audit_id === "string" && d.audit_id !== "" ? d.audit_id : report && typeof report.auditId === "string" && report.auditId !== "" ? report.auditId : null;
  const ctx = { url: page2.url, standard: SCAN_STANDARD, finishedAt: finishedAt.toISOString(), auditId };
  const built = report ? fromMcpBundle({ success: true, data: report }, ctx) : fromCiEnvelope(d, ctx);
  if (!built) return null;
  const model = { ...built, gateLevel: level };
  const access = report && isRec4(report.access) ? report.access : null;
  const lock = report && isRec4(report.lock) ? report.lock : null;
  const plan = lock && typeof lock.plan === "string" ? lock.plan : null;
  const mode = access && isExportMode(access.exportMode) ? access.exportMode : plan ? exportModeFor({ signedIn: true, plan }) : report ? "summary" : "full";
  return { model, mode, auditId };
}
function uniqueName(name, used) {
  if (!used.has(name)) {
    used.add(name);
    return name;
  }
  const ext = extname2(name);
  const stem = basename3(name, ext);
  for (let i = 2; ; i++) {
    const n = `${stem}-${i}${ext}`;
    if (!used.has(n)) {
      used.add(n);
      return n;
    }
  }
}
async function writeRunReports(pages, opts, deps) {
  const root = opts.cwd ?? process.cwd();
  const shownDir = resolve4(root, opts.dir);
  let dir = shownDir;
  let dirError = null;
  const mk = deps.mkdir ?? (async () => {
    try {
      dir = await ensureOutputDir(opts.dir, root);
    } catch (err) {
      if (err instanceof LocalFileError) dirError = err.message;
      throw err;
    }
  });
  const wr = deps.writeFile ?? (async (p, b) => writeLocalFile(p, b, root, { overwrite: opts.force === true, unique: opts.force !== true, hint: "cli" }));
  const now = opts.now ?? (() => /* @__PURE__ */ new Date());
  const dirSetting = opts.dirSetting ?? "--report-dir";
  const files = [];
  const problems = [];
  let exitCode = 0;
  const used = /* @__PURE__ */ new Set();
  try {
    await mk(dir);
  } catch {
    const message = dirError ?? tr2({
      en: `The report folder could not be created: ${opts.dir}. Choose a folder you can write to with ${dirSetting}.`,
      tr: `Rapor klas\xF6r\xFC olu\u015Fturulamad\u0131: ${opts.dir}. ${dirSetting} ile yazabildi\u011Finiz bir klas\xF6r se\xE7in.`,
      nl: `De rapportmap kon niet worden gemaakt: ${opts.dir}. Kies met ${dirSetting} een map waarnaar u kunt schrijven.`
    });
    return { files, problems: opts.formats.map((format) => ({ url: "", format, message })), exitCode: 2 };
  }
  for (const page2 of pages) {
    const finishedAt = now();
    const built = modelOf(page2, opts.level, finishedAt);
    if (!built) continue;
    const { model, auditId } = built;
    const mode = built.mode;
    for (const format of opts.formats) {
      try {
        if (mode === "none") throw new ReportError(tr2({ en: "Reports need an accessfy.ai account.", tr: "Rapor i\xE7in accessfy.ai hesab\u0131 gerekir.", nl: "Voor rapporten is een accessfy.ai-account nodig." }), 3);
        let bytes;
        let name;
        if (format === "pdf") {
          if (!auditId || !deps.engine) {
            throw new ReportError(
              tr2({
                en: "The PDF report needs a saved audit, and this scan was not saved (the site may not be verified). Verify the site in the dashboard, or use another format.",
                tr: "PDF raporu kay\u0131tl\u0131 bir denetim ister; bu tarama kaydedilmedi (site do\u011Frulanmam\u0131\u015F olabilir). Siteyi panelde do\u011Frulay\u0131n ya da ba\u015Fka bir bi\xE7im se\xE7in.",
                nl: "Het PDF-rapport vereist een opgeslagen audit, en deze scan is niet opgeslagen (de website is mogelijk niet geverifieerd). Verifieer de website in het dashboard, of gebruik een andere indeling."
              }),
              3
            );
          }
          let pdf;
          try {
            pdf = await deps.engine.fetchReport(auditId, "pdf", opts.lang);
          } catch (err) {
            throw new ReportError(err instanceof Error ? err.message : String(err), 3);
          }
          bytes = pdf.bytes;
          name = reportFilename(model, "json", pdf.mode ?? mode).replace(/\.json$/, ".pdf");
        } else {
          const out = renderReport(model, { format, exportMode: mode, lang: opts.lang, toolVersion: opts.toolVersion ?? VERSION, date: finishedAt });
          if (!out.ok) throw new ReportError(`${out.message}: ${out.url}`, 3);
          bytes = out.bytes;
          name = out.filename;
        }
        let path = join4(dir, uniqueName(name, used));
        try {
          const written = await wr(path, bytes);
          if (typeof written === "string") path = join4(shownDir, basename3(written));
        } catch (err) {
          if (err instanceof LocalFileError && err.code !== "io") throw new ReportError(err.message, 2);
          throw new ReportError(
            tr2({ en: `The report file could not be written: ${path}. Check the folder permissions or choose another ${dirSetting}.`, tr: `Rapor dosyas\u0131 yaz\u0131lamad\u0131: ${path}. Klas\xF6r izinlerini denetleyin ya da ba\u015Fka bir ${dirSetting} se\xE7in.`, nl: `Het rapportbestand kon niet worden geschreven: ${path}. Controleer de mapmachtigingen of kies een andere ${dirSetting}.` }),
            2
          );
        }
        files.push(path);
      } catch (err) {
        const re = err instanceof ReportError ? err : new ReportError(err instanceof Error ? err.message : String(err), 3);
        problems.push({ url: page2.url, format, message: re.message });
        if (exitCode === 0 || re.exitCode === 2) exitCode = re.exitCode;
      }
    }
  }
  return { files, problems, exitCode };
}
function reportLines(r) {
  return {
    info: r.files.map((f) => tr2({ en: `Report saved: ${f}`, tr: `Rapor kaydedildi: ${f}`, nl: `Rapport opgeslagen: ${f}` })),
    errors: r.problems.map((p) => tr2({ en: `Report (${p.format}${p.url ? `, ${p.url}` : ""}) not written: ${p.message}`, tr: `Rapor (${p.format}${p.url ? `, ${p.url}` : ""}) yaz\u0131lmad\u0131: ${p.message}`, nl: `Rapport (${p.format}${p.url ? `, ${p.url}` : ""}) niet geschreven: ${p.message}` }))
  };
}

// src/advanced/kit-reports.ts
var ACTION_VERSION = "1.1.1";
function parseActionReportFormats(raw, lang) {
  if (!raw) return [];
  const pop = pushLang(lang);
  try {
    return parseReportFormats(raw);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(msg.replace(/--report\b/g, "`report:`"));
  } finally {
    pop();
  }
}
async function writeActionReports(scans, opts, deps) {
  if (opts.formats.length === 0) return { files: [], info: [], errors: [] };
  const pop = pushLang(opts.lang);
  try {
    const engine = {
      async fetchReport(auditId, format, language) {
        const res = await fetchServerReport({
          apiKey: deps.apiKey,
          auditId,
          format,
          language,
          baseUrl: deps.apiUrl,
          fetch: deps.fetchImpl ?? fetch,
          signal: AbortSignal.timeout(18e4)
        });
        if (res.ok) return { bytes: res.bytes, mime: res.mime, mode: res.mode };
        if (res.status === 0) {
          const unreachable = {
            en: "Could not reach accessfy.ai to get the report. Re-run the job.",
            tr: "Rapor i\xE7in accessfy.ai'ye ula\u015F\u0131lamad\u0131. \u0130\u015Fi yeniden \xE7al\u0131\u015Ft\u0131r\u0131n.",
            nl: "accessfy.ai was niet bereikbaar om het rapport op te halen. Voer de job opnieuw uit."
          };
          throw new Error(unreachable[opts.lang]);
        }
        throw new Error(describeHttpError(res.status, JSON.stringify({ code: res.code }), res.retryAfter === null ? null : String(res.retryAfter)));
      }
    };
    const pages = scans.filter((s) => s.ok).map((s) => ({ url: s.url, data: s }));
    const root = await workspaceRoot(deps.cwd);
    const r = await writeRunReports(pages, {
      // Rapor dili en/tr/nl (G4-4): run-reports dili yalnız report-kit'e (renderReport, fetchReport) geçirir; report-kit nl destekler.
      formats: opts.formats,
      dir: opts.dir,
      lang: opts.lang,
      level: opts.level,
      cwd: root,
      toolVersion: ACTION_VERSION,
      dirSetting: "`report-dir`"
    }, {
      engine,
      // A5 (inceleme 3): rapor klasörü ve dosyaları gerçek yol denetimli (dışarı gösteren sembolik bağ izlenmez).
      mkdir: async (d) => void await mkdirInWorkspace(root, d),
      writeFile: async (p, b) => void await writeWorkspaceFile(root, p, b)
    });
    const lines = reportLines(r);
    const rel = (f) => (f.startsWith(root) ? f.slice(root.length).replace(/^[\\/]+/, "") : f).split("\\").join("/");
    return { files: r.files.map(rel), info: lines.info.map((l) => l.split(root).join(".").split(deps.cwd).join(".")), errors: lines.errors };
  } finally {
    pop();
  }
}

// ../mcp-server/src/locate/index.ts
import { promises as fs4 } from "node:fs";

// ../mcp-server/src/locate/hints.ts
var MAX_HINT_VALUE = 200;
var MAX_TEXT = 120;
var STRONG_ATTRS = ["data-testid", "data-test-id", "data-test", "data-cy", "data-qa", "data-id"];
var LABEL_ATTRS = ["aria-label", "name", "placeholder", "alt", "title", "for", "href", "aria-describedby", "aria-labelledby", "aria-controls"];
var WEAK_ATTRS = ["role", "type"];
var KNOWN_ATTRS = /* @__PURE__ */ new Set([...STRONG_ATTRS, ...LABEL_ATTRS, ...WEAK_ATTRS]);
function emptyHints() {
  return { classes: [], attributes: {}, context: { ids: [], classes: [] } };
}
function cap(s, n = MAX_HINT_VALUE) {
  return s.length > n ? s.slice(0, n) : s;
}
function isHashedClass(c) {
  return /^(?:css|jsx|sc|svelte|emotion|chakra|tw|mui|makeStyles|astro)-[A-Za-z0-9_-]{4,}$/.test(c) || /^s-[A-Za-z0-9_-]{8,}$/.test(c) || // Uzun, rakam ve harf karışık, ayraçsız ad (ör. "a1b2c3d4"): okunur bir sınıf adı değildir.
  /^[A-Za-z0-9]{6,}$/.test(c) && /\d/.test(c) && /[A-Za-z]/.test(c) && !/^[a-z]+\d{1,2}$/.test(c);
}
function parseCssModuleClass(c) {
  let m = /^([A-Za-z][\w-]*?)_([A-Za-z][\w-]*)__[\w-]{5,}$/.exec(c);
  if (m) return { name: m[2], module: m[1].replace(/[-_]module$/i, "") };
  m = /^_([A-Za-z][\w-]*)_[a-z0-9]{5,}(?:_\d+)?$/.exec(c);
  if (m) return { name: m[1] };
  return null;
}
function classHints(names) {
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  for (const raw of names) {
    const c = cap(raw.trim(), 100);
    if (!c) continue;
    const mod = parseCssModuleClass(c);
    const hint = mod ?? (isHashedClass(c) ? null : { name: c });
    if (!hint) continue;
    const key = `${hint.module ?? ""}|${hint.name}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(hint);
    if (out.length >= 12) break;
  }
  return out;
}
function splitCompounds(selector) {
  const out = [];
  let cur = "";
  let depthB = 0;
  let depthP = 0;
  let quote = null;
  for (let i = 0; i < selector.length; i++) {
    const ch = selector[i];
    if (ch === "\\" && i + 1 < selector.length) {
      cur += ch + selector[i + 1];
      i++;
      continue;
    }
    if (quote) {
      cur += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === "[") depthB++;
    else if (ch === "]") depthB = Math.max(0, depthB - 1);
    else if (ch === "(") depthP++;
    else if (ch === ")") depthP = Math.max(0, depthP - 1);
    if (depthB === 0 && depthP === 0) {
      if (ch === ",") break;
      if (ch === " " || ch === ">" || ch === "+" || ch === "~" || ch === "	" || ch === "\n") {
        if (cur) out.push(cur);
        cur = "";
        continue;
      }
    }
    cur += ch;
  }
  if (cur) out.push(cur);
  return out;
}
function unescapeCss(s) {
  return s.replace(
    /\\([0-9a-fA-F]{1,6})\s?|\\(.)/g,
    (_m, hex, ch) => hex ? String.fromCodePoint(parseInt(hex, 16)) : ch ?? ""
  );
}
function parseCompound(c) {
  const out = { classes: [], attributes: {} };
  let i = 0;
  const ident = () => {
    let s = "";
    while (i < c.length) {
      const ch = c[i];
      if (ch === "\\" && i + 1 < c.length) {
        s += ch + c[i + 1];
        i += 2;
        continue;
      }
      if (/[\w -￿-]/.test(ch)) {
        s += ch;
        i++;
        continue;
      }
      break;
    }
    return unescapeCss(s);
  };
  if (c[0] === "*") i = 1;
  else if (/[A-Za-z]/.test(c[0] ?? "")) out.tag = ident().toLowerCase();
  while (i < c.length) {
    const ch = c[i];
    if (ch === "#") {
      i++;
      out.id = ident();
    } else if (ch === ".") {
      i++;
      const cls = ident();
      if (cls) out.classes.push(cls);
    } else if (ch === "[") {
      const end = findClose(c, i, "[", "]");
      const body = c.slice(i + 1, end);
      const m = /^\s*([\w:-]+)\s*(?:([~|^$*]?=)\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|([^\s\]]+))\s*(?:\s[is])?)?\s*$/.exec(body);
      if (m) {
        const name = m[1].toLowerCase();
        const value = m[3] ?? m[4] ?? m[5];
        if (value !== void 0 && (m[2] === "=" || m[2] === "~=")) {
          if (name === "class") out.classes.push(...unescapeCss(value).split(/\s+/).filter(Boolean));
          else if (name === "id") out.id = unescapeCss(value);
          else out.attributes[name] = cap(unescapeCss(value));
        }
      }
      i = end + 1;
    } else if (ch === ":") {
      i++;
      if (c[i] === ":") i++;
      ident();
      if (c[i] === "(") i = findClose(c, i, "(", ")") + 1;
    } else i++;
  }
  return out;
}
function findClose(s, start, open, close) {
  let depth = 0;
  let quote = null;
  for (let k = start; k < s.length; k++) {
    const ch = s[k];
    if (ch === "\\") {
      k++;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === open) depth++;
    else if (ch === close) {
      depth--;
      if (depth === 0) return k;
    }
  }
  return s.length;
}
function hintsFromSelector(selector) {
  const h = emptyHints();
  const parts = splitCompounds(cap(selector.trim(), 2e3));
  if (parts.length === 0) return h;
  const target = parseCompound(parts[parts.length - 1]);
  applyCompound(h, target);
  for (const p of parts.slice(0, -1)) {
    const c = parseCompound(p);
    if (c.id) h.context.ids.push(cap(c.id));
    for (const k of classHints(c.classes)) h.context.classes.push(k.name);
  }
  return h;
}
function applyCompound(h, c) {
  if (c.tag) h.tag = c.tag;
  if (c.id) h.id = cap(c.id);
  h.classes = classHints(c.classes);
  for (const [k, v] of Object.entries(c.attributes)) if (KNOWN_ATTRS.has(k) || k.startsWith("data-")) h.attributes[k] = v;
}
function splitXPathSteps(xpath) {
  const out = [];
  let cur = "";
  let depth = 0;
  let quote = null;
  for (const ch of xpath) {
    if (quote) {
      cur += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === "[") depth++;
    if (ch === "]") depth = Math.max(0, depth - 1);
    if (ch === "/" && depth === 0) {
      if (cur) out.push(cur);
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur) out.push(cur);
  return out;
}
function parseXPathStep(step) {
  const out = { classes: [], attributes: {} };
  const tagM = /^(?:[\w-]+::)?([A-Za-z*][\w:-]*)/.exec(step);
  if (tagM && tagM[1] !== "*" && !/^(?:text|node)$/.test(tagM[1])) out.tag = tagM[1].toLowerCase().replace(/^[\w-]+:/, "");
  const attrRe2 = /@([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = attrRe2.exec(step)) !== null) {
    const name = m[1].toLowerCase();
    const value = m[2] ?? m[3] ?? "";
    if (name === "id") out.id = value;
    else if (name === "class") out.classes.push(...value.split(/\s+/).filter(Boolean));
    else out.attributes[name] = cap(value);
  }
  const containsRe = /contains\(\s*(?:concat\([^)]*\)|@class)\s*,\s*(?:"\s*([^"]*?)\s*"|'\s*([^']*?)\s*')\s*\)/g;
  while ((m = containsRe.exec(step)) !== null) {
    const v = (m[1] ?? m[2] ?? "").trim();
    if (v) out.classes.push(...v.split(/\s+/));
  }
  const textM = /(?:text\(\)|normalize-space\((?:\.|text\(\))?\)|\.)\s*=\s*(?:"([^"]*)"|'([^']*)')/.exec(step);
  if (textM) out.text = cap((textM[1] ?? textM[2] ?? "").trim(), MAX_TEXT);
  return out;
}
function hintsFromXPath(xpath) {
  const h = emptyHints();
  const steps = splitXPathSteps(cap(xpath.trim(), 2e3)).filter((s) => s !== "." && s !== "..");
  if (steps.length === 0) return h;
  const last = parseXPathStep(steps[steps.length - 1]);
  applyCompound(h, last);
  if (last.text) h.text = last.text;
  for (const s of steps.slice(0, -1)) {
    const c = parseXPathStep(s);
    if (c.id) h.context.ids.push(cap(c.id));
    for (const k of classHints(c.classes)) h.context.classes.push(k.name);
  }
  return h;
}
var ENTITIES2 = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };
function decodeEntities(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
    if (e[0] === "#") {
      const n = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(n) && n > 0 && n < 1114112 ? String.fromCodePoint(n) : m;
    }
    return ENTITIES2[e.toLowerCase()] ?? m;
  });
}
function hintsFromHtml(html) {
  const h = emptyHints();
  const src = html.length > 2e4 ? html.slice(0, 2e4) : html;
  const open = /^\s*<([A-Za-z][\w:-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/.exec(src);
  if (!open) {
    const text2 = visibleText(src);
    if (text2) h.text = text2;
    return h;
  }
  h.tag = open[1].toLowerCase();
  const attrs = parseAttributes(open[2] ?? "");
  const classes = [];
  for (const [name, value] of attrs) {
    if (name === "id") h.id = cap(value);
    else if (name === "class") classes.push(...value.split(/\s+/).filter(Boolean));
    else if (KNOWN_ATTRS.has(name) || name.startsWith("data-") && value && !/^data-v-[0-9a-f]{6,}$/.test(name) && !/^data-(?:inspector|source|v-inspector)\b/.test(name)) h.attributes[name] = cap(value);
  }
  h.classes = classHints(classes);
  const inspector = inspectorTrace(attrs);
  if (inspector) h.inspector = inspector;
  const inner = src.slice(open[0].length);
  const text = visibleText(inner);
  if (text) h.text = text;
  return h;
}
function parseAttributes(s) {
  const out = [];
  const re = /([^\s"'=<>\/`]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(s)) !== null) {
    out.push([m[1].toLowerCase(), decodeEntities(m[2] ?? m[3] ?? m[4] ?? "")]);
    if (out.length > 60) break;
  }
  return out;
}
function visibleText(html) {
  const t = decodeEntities(
    html.replace(/<(script|style|template)\b[\s\S]*?<\/\1\s*>/gi, " ").replace(/<!--[\s\S]*?-->/g, " ").replace(/<[^>]*>/g, " ")
  ).replace(/\s+/g, " ").trim();
  return t ? cap(t, MAX_TEXT) : void 0;
}
function inspectorTrace(attrs) {
  const get = (n) => attrs.find(([k]) => k === n)?.[1];
  const num2 = (v) => v && /^\d{1,7}$/.test(v) ? Number(v) : void 0;
  const rel = get("data-inspector-relative-path");
  const rl = num2(get("data-inspector-line"));
  if (rel && rl) return { file: cap(rel, 500), line: rl, column: num2(get("data-inspector-column")), attribute: "data-inspector-relative-path" };
  const sf = get("data-source-file");
  const sl = num2(get("data-source-line"));
  if (sf && sl) return { file: cap(sf, 500), line: sl, column: num2(get("data-source-column")), attribute: "data-source-file" };
  for (const name of ["data-v-inspector", "data-source", "data-inspector"]) {
    const v = get(name);
    const m = v ? /^(.+?):(\d{1,7})(?::(\d{1,7}))?$/.exec(v) : null;
    if (m) return { file: cap(m[1], 500), line: Number(m[2]), column: m[3] ? Number(m[3]) : void 0, attribute: name };
  }
  return void 0;
}
function mergeHints(...all) {
  const h = emptyHints();
  for (const x of all) {
    h.tag ??= x.tag;
    h.id ??= x.id;
    h.text ??= x.text;
    h.inspector ??= x.inspector;
    for (const [k, v] of Object.entries(x.attributes)) if (!(k in h.attributes)) h.attributes[k] = v;
    for (const c of x.classes) if (!h.classes.some((y) => y.name === c.name && y.module === c.module)) h.classes.push(c);
    for (const id of x.context.ids) if (!h.context.ids.includes(id)) h.context.ids.push(id);
    for (const c of x.context.classes) if (!h.context.classes.includes(c)) h.context.classes.push(c);
  }
  return h;
}
function isEmptyHints(h) {
  return !h.id && !h.text && h.classes.length === 0 && Object.keys(h.attributes).length === 0 && !h.inspector && h.context.ids.length === 0;
}

// ../mcp-server/src/locate/matcher.ts
var WEIGHTS = {
  id: 10,
  idLiteral: 3,
  strongAttr: 9,
  strongLiteral: 3,
  labelAttr: 6,
  labelLiteral: 2.5,
  weakAttr: 0.5,
  textNode: 5,
  textString: 3.5,
  textLoose: 2.5,
  classEach: 1.5,
  classCap: 6,
  classTogether: 2,
  moduleClass: 4,
  moduleFile: 3,
  tag: 1,
  contextId: 1.5,
  contextClass: 0.5,
  inBundle: 0.5
};
var WINDOW = 8;
var MIN_SCORE = 2.5;
var MAX_LINE_LENGTH = 2e3;
function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
function literalRe(v) {
  return new RegExp(`["'\`]${escapeRe(v)}["'\`]`);
}
function attrRe(attr, v) {
  const names = [escapeRe(attr)];
  if (attr === "for") names.push("htmlFor");
  if (attr === "class") names.push("className");
  const n = `(?:${names.join("|")})`;
  const val = escapeRe(v);
  return new RegExp(`(?:^|[\\s:@{(,])${n}\\s*[=:]\\s*(?:\\{\\s*)?(?:"'?|'"?|\`)${val}(?:'?"|"?'|\`)`);
}
function classTokenRe(c) {
  return new RegExp(`(?:^|[\\s"'\`{(,])${escapeRe(c)}(?=$|[\\s"'\`}),:])`);
}
var CLASS_CONTEXT_RE = /\b(?:class|className|classList|classNames?|clsx|cn|cx|tw|twMerge|ngClass)\b|:class|class:/;
function frameworkOf(path, content) {
  const p = path.toLowerCase();
  if (p.endsWith(".vue")) return "vue";
  if (p.endsWith(".svelte")) return "svelte";
  if (p.endsWith(".astro")) return "astro";
  if (p.endsWith(".html") || p.endsWith(".htm")) return "html";
  if (/\.(?:tsx|jsx)$/.test(p) || /from\s+["']react["']|React\./.test(content)) return "react";
  return "other";
}
function maxScore(h) {
  let s = 0;
  if (h.id) s += WEIGHTS.id;
  for (const k of Object.keys(h.attributes)) {
    if (STRONG_ATTRS.includes(k) || k.startsWith("data-")) s += WEIGHTS.strongAttr;
    else if (LABEL_ATTRS.includes(k)) s += WEIGHTS.labelAttr;
    else if (WEAK_ATTRS.includes(k)) s += WEIGHTS.weakAttr;
  }
  if (h.text && h.text.length >= 2) s += WEIGHTS.textNode;
  const plain = h.classes.filter((c) => !c.module).length;
  if (plain) s += Math.min(WEIGHTS.classCap, plain * WEIGHTS.classEach) + (plain >= 2 ? WEIGHTS.classTogether : 0);
  if (h.classes.some((c) => c.module)) s += WEIGHTS.moduleClass + WEIGHTS.moduleFile;
  if (h.tag) s += WEIGHTS.tag;
  return s;
}
function collectHits(file, h) {
  const hits = [];
  const lines = file.content.split(/\r?\n/);
  const strongAttrs = Object.entries(h.attributes).filter(([k]) => STRONG_ATTRS.includes(k) || k.startsWith("data-") && !LABEL_ATTRS.includes(k));
  const labelAttrs = Object.entries(h.attributes).filter(([k]) => LABEL_ATTRS.includes(k));
  const weakAttrs = Object.entries(h.attributes).filter(([k]) => WEAK_ATTRS.includes(k));
  const idAttr = h.id ? attrRe("id", h.id) : null;
  const idLit = h.id ? literalRe(h.id) : null;
  const strongRes = strongAttrs.map(([k, v]) => ({ k, v, attr: attrRe(k, v), lit: literalRe(v) }));
  const labelRes = labelAttrs.filter(([, v]) => v.length >= 1).map(([k, v]) => ({ k, v, attr: attrRe(k, v), lit: v.length >= 2 ? literalRe(v) : null }));
  const weakRes = weakAttrs.map(([k, v]) => ({ k, v, attr: attrRe(k, v) }));
  const text = h.text && h.text.length >= 2 ? h.text : void 0;
  const textHead = text && text.length > 40 ? text.slice(0, 40).replace(/\s+\S*$/, "") : void 0;
  const textNodeRe = text ? new RegExp(`(?:>|^)\\s*${escapeRe(text)}\\s*(?:<|$)`) : null;
  const plainClasses = h.classes.filter((c) => !c.module).map((c) => ({ name: c.name, re: classTokenRe(c.name) }));
  const moduleClasses = h.classes.filter((c) => c.module).map((c) => ({
    name: c.name,
    re: new RegExp(`\\b\\w+(?:\\.${escapeRe(c.name)}\\b|\\[\\s*["'\`]${escapeRe(c.name)}["'\`]\\s*\\])`)
  }));
  const tagRe = h.tag ? new RegExp(`<${escapeRe(h.tag)}(?=[\\s>/]|$)`, "i") : null;
  const ctxIdRes = h.context.ids.map((id) => ({ id, re: attrRe("id", id) }));
  const ctxClassRes = h.context.classes.slice(0, 6).map((c) => ({ c, re: classTokenRe(c) }));
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i];
    if (line.length > MAX_LINE_LENGTH) line = line.slice(0, MAX_LINE_LENGTH);
    const ln = i + 1;
    const col = (re) => {
      const m = re.exec(line);
      return m ? m.index + 1 : 1;
    };
    if (idAttr && idAttr.test(line)) hits.push({ line: ln, column: col(idAttr), feature: "id", group: "other", weight: WEIGHTS.id, detail: `id "${h.id}"` });
    else if (idLit && idLit.test(line)) hits.push({ line: ln, column: col(idLit), feature: "id", group: "other", weight: WEIGHTS.idLiteral, detail: `"${h.id}" (id value as a string)` });
    for (const a of strongRes) {
      if (a.attr.test(line)) hits.push({ line: ln, column: col(a.attr), feature: `attr:${a.k}`, group: "other", weight: WEIGHTS.strongAttr, detail: `${a.k} "${a.v}"` });
      else if (a.lit.test(line)) hits.push({ line: ln, column: col(a.lit), feature: `attr:${a.k}`, group: "other", weight: WEIGHTS.strongLiteral, detail: `"${a.v}" (${a.k} value as a string)` });
    }
    for (const a of labelRes) {
      if (a.attr.test(line)) hits.push({ line: ln, column: col(a.attr), feature: `attr:${a.k}`, group: "other", weight: WEIGHTS.labelAttr, detail: `${a.k} "${a.v}"` });
      else if (a.lit && a.lit.test(line)) hits.push({ line: ln, column: col(a.lit), feature: `attr:${a.k}`, group: "other", weight: WEIGHTS.labelLiteral, detail: `"${a.v}" (${a.k} value as a string)` });
    }
    for (const a of weakRes) if (a.attr.test(line)) hits.push({ line: ln, column: col(a.attr), feature: `attr:${a.k}`, group: "other", weight: WEIGHTS.weakAttr, detail: `${a.k} "${a.v}"` });
    if (text) {
      const idx = line.indexOf(text);
      if (idx >= 0) {
        const quoted = idx > 0 && /["'`]/.test(line[idx - 1]) && /["'`]/.test(line[idx + text.length] ?? "");
        const node = textNodeRe.test(line);
        const w = node ? WEIGHTS.textNode : quoted ? WEIGHTS.textString : WEIGHTS.textLoose;
        hits.push({ line: ln, column: idx + 1, feature: "text", group: "other", weight: w, detail: `text "${text}"` });
      } else if (textHead && textHead.length >= 12) {
        const j = line.indexOf(textHead);
        if (j >= 0) hits.push({ line: ln, column: j + 1, feature: "text", group: "other", weight: WEIGHTS.textLoose, detail: `text starting "${textHead}"` });
      }
    }
    if (plainClasses.length && CLASS_CONTEXT_RE.test(line)) {
      for (const c of plainClasses) if (c.re.test(line)) hits.push({ line: ln, column: col(c.re), feature: `class:${c.name}`, group: "class", weight: WEIGHTS.classEach, detail: `class "${c.name}"` });
    }
    for (const c of moduleClasses) if (c.re.test(line)) hits.push({ line: ln, column: col(c.re), feature: `module:${c.name}`, group: "other", weight: WEIGHTS.moduleClass, detail: `CSS module class "${c.name}"` });
    if (tagRe && tagRe.test(line)) hits.push({ line: ln, column: col(tagRe), feature: "tag", group: "other", weight: WEIGHTS.tag, detail: `<${h.tag}>` });
    for (const c of ctxIdRes) if (c.re.test(line)) hits.push({ line: ln, column: col(c.re), feature: `ctx-id:${c.id}`, group: "other", weight: WEIGHTS.contextId, detail: `parent id "${c.id}"` });
    if (CLASS_CONTEXT_RE.test(line)) {
      for (const c of ctxClassRes) if (c.re.test(line)) hits.push({ line: ln, column: col(c.re), feature: `ctx-class:${c.c}`, group: "other", weight: WEIGHTS.contextClass, detail: `parent class "${c.c}"` });
    }
  }
  return hits;
}
function scoreWindow(hits) {
  const best = /* @__PURE__ */ new Map();
  for (const x of hits) {
    const cur = best.get(x.feature);
    if (!cur || x.weight > cur.weight) best.set(x.feature, x);
  }
  const used = [...best.values()];
  let classSum = 0;
  let classN = 0;
  let other = 0;
  let substantive = false;
  for (const x of used) {
    if (x.group === "class") {
      classSum += x.weight;
      classN++;
    } else other += x.weight;
    if (x.feature !== "tag" && !x.feature.startsWith("ctx-")) substantive = true;
  }
  if (!substantive) return { score: 0, used };
  const classScore = Math.min(WEIGHTS.classCap, classSum) + (classN >= 2 ? WEIGHTS.classTogether : 0);
  return { score: other + classScore, used };
}
function bestWindows(hits) {
  if (hits.length === 0) return [];
  const sorted = [...hits].sort((a, b) => a.line - b.line || a.column - b.column);
  const windows = [];
  for (let s = 0; s < sorted.length; s++) {
    const startLine = sorted[s].line;
    if (s > 0 && sorted[s - 1].line === startLine) continue;
    const inWin = [];
    for (let k = s; k < sorted.length && sorted[k].line < startLine + WINDOW; k++) inWin.push(sorted[k]);
    const { score: score2, used } = scoreWindow(inWin);
    if (score2 > 0) windows.push({ start: startLine, score: score2, hits: used });
  }
  windows.sort((a, b) => b.score - a.score || a.start - b.start);
  const picked = [];
  for (const w of windows) {
    if (picked.some((p) => Math.abs(p.start - w.start) < WINDOW)) continue;
    picked.push(w);
    if (picked.length >= 3) break;
  }
  return picked;
}
function anchorOf(w, lines, tag) {
  const strongest = [...w.hits].sort((a, b) => b.weight - a.weight || a.line - b.line)[0];
  if (tag) {
    const tagRe = new RegExp(`<${escapeRe(tag)}(?=[\\s>/]|$)`, "i");
    for (let ln = strongest.line; ln >= Math.max(1, strongest.line - WINDOW + 1); ln--) {
      const m = tagRe.exec(lines[ln - 1] ?? "");
      if (m) return { line: ln, column: m.index + 1 };
      if (ln < strongest.line && /\/>|<\/[\w.-]+>\s*$/.test(lines[ln - 1] ?? "")) break;
    }
  }
  return { line: strongest.line, column: strongest.column };
}
function matchFiles(files, h, opts = {}) {
  const max = opts.max ?? 5;
  const minScore2 = opts.minScore ?? MIN_SCORE;
  const denom = Math.max(maxScore(h), 1);
  const modules = new Set(h.classes.map((c) => c.module).filter((m) => !!m).map((m) => m.toLowerCase()));
  const out = [];
  for (const f of files) {
    const hits = collectHits(f, h);
    if (hits.length === 0) continue;
    const lines = f.content.split(/\r?\n/);
    const base = f.path.split("/").pop() ?? f.path;
    const stem = base.replace(/\.[^.]+$/, "").replace(/\.module$/, "").toLowerCase();
    const moduleBonus = modules.has(stem) ? WEIGHTS.moduleFile : 0;
    const bundleBonus = f.inBundle ? WEIGHTS.inBundle : 0;
    for (const w of bestWindows(hits)) {
      const score2 = w.score + moduleBonus + bundleBonus;
      if (score2 < minScore2) continue;
      const at = anchorOf(w, lines, h.tag);
      const reasons = w.hits.sort((a, b) => b.weight - a.weight).map((x) => ({ feature: x.feature, weight: x.weight, line: x.line, detail: x.detail }));
      if (moduleBonus) reasons.push({ feature: "module-file", weight: moduleBonus, line: at.line, detail: `file name matches CSS module "${stem}"` });
      if (bundleBonus) reasons.push({ feature: "in-bundle", weight: bundleBonus, line: at.line, detail: "listed in the page's source map" });
      out.push({
        path: f.path,
        line: at.line,
        column: at.column,
        score: round2(score2),
        confidence: round2(Math.min(1, score2 / denom)),
        reasons,
        inWorkspace: f.inWorkspace,
        framework: frameworkOf(f.path, f.content),
        snippet: (lines[at.line - 1] ?? "").trim().slice(0, 200)
      });
    }
  }
  out.sort((a, b) => b.score - a.score || Number(b.inWorkspace) - Number(a.inWorkspace) || a.path.localeCompare(b.path) || a.line - b.line);
  return out.slice(0, max);
}
function round2(n) {
  return Math.round(n * 100) / 100;
}

// ../mcp-server/src/locate/workspace.ts
import { promises as fs3 } from "node:fs";
import { isAbsolute as isAbsolute4, join as join5, relative as relative4, resolve as resolve5, sep as sep4 } from "node:path";

// ../mcp-server/src/locate/source-map.ts
var B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
var B64_INDEX = (() => {
  const t = new Int8Array(128).fill(-1);
  for (let i = 0; i < B64.length; i++) t[B64.charCodeAt(i)] = i;
  return t;
})();
var VLQ_CONTINUATION = 32;
var VLQ_MASK = 31;
var VLQ_MAX_SHIFT = 35;
var SourceMapError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "SourceMapError";
  }
};
function readVlq(text, start) {
  let result = 0;
  let shift = 0;
  let i = start;
  for (; ; ) {
    if (i >= text.length) throw new SourceMapError(`VLQ value is cut off at position ${start}`);
    const code = text.charCodeAt(i);
    const digit = code < 128 ? B64_INDEX[code] : -1;
    if (digit < 0) throw new SourceMapError(`Invalid base64 VLQ character "${text[i]}" at position ${i}`);
    i++;
    result += (digit & VLQ_MASK) * 2 ** shift;
    if ((digit & VLQ_CONTINUATION) === 0) break;
    shift += 5;
    if (shift > VLQ_MAX_SHIFT) throw new SourceMapError(`VLQ value too long at position ${start}`);
  }
  const negative = result % 2 === 1;
  const magnitude = Math.floor(result / 2);
  return [negative ? -magnitude : magnitude, i];
}
function decodeMappings(mappings) {
  const lines = [];
  let line = [];
  let genCol = 0;
  let source = 0;
  let origLine = 0;
  let origCol = 0;
  let name = 0;
  let i = 0;
  const n = mappings.length;
  while (i <= n) {
    const c = i < n ? mappings[i] : ";";
    if (c === ";") {
      if (line.length > 1 && !isSorted(line)) line.sort((a, b) => a.generatedColumn - b.generatedColumn);
      lines.push(line);
      line = [];
      genCol = 0;
      i++;
      if (i > n) break;
      continue;
    }
    if (c === ",") {
      i++;
      continue;
    }
    const fields = [];
    while (i < n && mappings[i] !== "," && mappings[i] !== ";") {
      const [v, next] = readVlq(mappings, i);
      fields.push(v);
      i = next;
    }
    if (fields.length !== 1 && fields.length !== 4 && fields.length !== 5) {
      throw new SourceMapError(`Mapping segment has ${fields.length} fields (expected 1, 4 or 5) on generated line ${lines.length + 1}`);
    }
    genCol += fields[0];
    if (genCol < 0) throw new SourceMapError(`Negative generated column on generated line ${lines.length + 1}`);
    const seg = { generatedColumn: genCol };
    if (fields.length >= 4) {
      source += fields[1];
      origLine += fields[2];
      origCol += fields[3];
      if (source < 0 || origLine < 0 || origCol < 0) throw new SourceMapError(`Negative source position on generated line ${lines.length + 1}`);
      seg.source = source;
      seg.originalLine = origLine;
      seg.originalColumn = origCol;
      if (fields.length === 5) {
        name += fields[4];
        if (name < 0) throw new SourceMapError(`Negative name index on generated line ${lines.length + 1}`);
        seg.name = name;
      }
    }
    line.push(seg);
  }
  return lines;
}
function isSorted(segs) {
  for (let k = 1; k < segs.length; k++) if (segs[k].generatedColumn < segs[k - 1].generatedColumn) return false;
  return true;
}
function isRecord2(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function joinSourceRoot(root, source) {
  if (!root || /^[a-z][a-z0-9+.-]*:/i.test(source) || source.startsWith("/")) return source;
  return root.endsWith("/") ? root + source : `${root}/${source}`;
}
var BasicConsumer = class {
  constructor(raw) {
    this.raw = raw;
    if (raw.version !== 3) throw new SourceMapError(`Unsupported source map version ${String(raw.version)} (expected 3)`);
    if (!Array.isArray(raw.sources)) throw new SourceMapError("Source map has no sources list");
    if (typeof raw.mappings !== "string") throw new SourceMapError("Source map has no mappings string");
    const root = typeof raw.sourceRoot === "string" ? raw.sourceRoot : "";
    this.file = typeof raw.file === "string" ? raw.file : null;
    this.srcs = raw.sources.map((s) => joinSourceRoot(root, typeof s === "string" ? s : ""));
    const sc = Array.isArray(raw.sourcesContent) ? raw.sourcesContent : [];
    this.contents = this.srcs.map((_, k) => typeof sc[k] === "string" ? sc[k] : null);
    this.names = Array.isArray(raw.names) ? raw.names.map((x) => typeof x === "string" ? x : "") : [];
  }
  file;
  srcs;
  contents;
  names;
  lines = null;
  /** Eşlemeler ilk sorguda çözülür (yalnız kaynak listesi isteyen kullanım büyük `mappings` dizgisini çözmez). */
  decoded() {
    if (!this.lines) this.lines = decodeMappings(this.raw.mappings);
    return this.lines;
  }
  sources() {
    return this.srcs.map((source, k) => ({ source, content: this.contents[k] ?? null }));
  }
  originalPositionFor(line, column) {
    if (!Number.isInteger(line) || line < 1 || !Number.isInteger(column) || column < 0) return null;
    const segs = this.decoded()[line - 1];
    if (!segs || segs.length === 0) return null;
    let lo = 0;
    let hi = segs.length - 1;
    let found = -1;
    while (lo <= hi) {
      const mid = lo + hi >> 1;
      if (segs[mid].generatedColumn <= column) {
        found = mid;
        lo = mid + 1;
      } else hi = mid - 1;
    }
    if (found < 0) return null;
    const seg = segs[found];
    if (seg.source === void 0 || seg.originalLine === void 0 || seg.originalColumn === void 0) return null;
    const source = this.srcs[seg.source];
    if (source === void 0) throw new SourceMapError(`Mapping points to source index ${seg.source}, but the map lists ${this.srcs.length} sources`);
    return {
      source,
      line: seg.originalLine + 1,
      column: seg.originalColumn,
      name: seg.name !== void 0 ? this.names[seg.name] ?? null : null
    };
  }
};
var IndexConsumer = class {
  constructor(file, sections) {
    this.sections = sections;
    this.file = typeof file === "string" ? file : null;
  }
  file;
  sources() {
    const seen = /* @__PURE__ */ new Set();
    const out = [];
    for (const s of this.sections) {
      for (const e of s.map.sources()) {
        if (seen.has(e.source)) continue;
        seen.add(e.source);
        out.push(e);
      }
    }
    return out;
  }
  originalPositionFor(line, column) {
    const l0 = line - 1;
    let pick;
    for (const s of this.sections) {
      if (s.line < l0 || s.line === l0 && s.column <= column) pick = s;
      else break;
    }
    if (!pick) return null;
    const col = l0 === pick.line ? column - pick.column : column;
    return pick.map.originalPositionFor(l0 - pick.line + 1, col);
  }
};
function stripPrefix(text) {
  let t = text.charCodeAt(0) === 65279 ? text.slice(1) : text;
  if (t.startsWith(")]}'")) {
    const nl2 = t.indexOf("\n");
    t = nl2 >= 0 ? t.slice(nl2 + 1) : "";
  }
  return t;
}
function parseSourceMap(input2) {
  let raw = input2;
  if (typeof input2 === "string") {
    try {
      raw = JSON.parse(stripPrefix(input2));
    } catch {
      throw new SourceMapError("Source map is not valid JSON");
    }
  }
  return consumerFor(raw, 0);
}
function consumerFor(raw, depth) {
  if (!isRecord2(raw)) throw new SourceMapError("Source map must be a JSON object");
  if (Array.isArray(raw.sections)) {
    if (depth > 2) throw new SourceMapError("Source map sections are nested too deeply");
    if (raw.version !== 3) throw new SourceMapError(`Unsupported source map version ${String(raw.version)} (expected 3)`);
    const sections = raw.sections.map((s, k) => {
      if (!isRecord2(s) || !isRecord2(s.offset)) throw new SourceMapError(`Source map section ${k} has no offset`);
      const line = s.offset.line;
      const column = s.offset.column;
      if (typeof line !== "number" || typeof column !== "number" || line < 0 || column < 0) throw new SourceMapError(`Source map section ${k} has an invalid offset`);
      if (s.map === void 0) throw new SourceMapError(`Source map section ${k} refers to an external map (url); only embedded maps are supported`);
      return { line, column, map: consumerFor(s.map, depth + 1) };
    });
    for (let k = 1; k < sections.length; k++) {
      const a = sections[k - 1];
      const b = sections[k];
      if (b.line < a.line || b.line === a.line && b.column < a.column) throw new SourceMapError("Source map sections are not in order");
    }
    return new IndexConsumer(raw.file, sections);
  }
  return new BasicConsumer(raw);
}
function findSourceMappingUrl(code) {
  const re = /(?:\/\/[#@]|\/\*[#@])\s*sourceMappingURL=([^\s'"*]+)\s*(?:\*\/)?/g;
  let last = null;
  let m;
  while ((m = re.exec(code)) !== null) last = m[1] ?? null;
  return last;
}
function decodeDataUrl(url) {
  const m = /^data:([^,]*?),([\s\S]*)$/.exec(url);
  if (!m) return null;
  const meta = m[1] ?? "";
  const body = m[2] ?? "";
  if (!/^application\/json/i.test(meta) && meta !== "" && !/^text\/plain/i.test(meta)) return null;
  if (/;base64$/i.test(meta)) return Buffer.from(body, "base64").toString("utf8");
  try {
    return decodeURIComponent(body);
  } catch {
    return null;
  }
}

// ../mcp-server/src/locate/workspace.ts
var DEFAULT_EXTENSIONS = [".tsx", ".jsx", ".vue", ".svelte", ".astro", ".html"];
var SKIP_DIRS = /* @__PURE__ */ new Set([
  "node_modules",
  "dist",
  "build",
  "out",
  "coverage",
  "vendor",
  "bower_components",
  "target",
  "storybook-static",
  "__pycache__",
  "tmp",
  "temp"
]);
var LIMITS = {
  maxFiles: 5e3,
  maxFileBytes: 512 * 1024,
  maxTotalBytes: 64 * 1024 * 1024,
  maxMapBytes: 32 * 1024 * 1024,
  maxScriptBytes: 20 * 1024 * 1024,
  maxScripts: 30,
  fetchTimeoutMs: 1e4
};
function toPosix(p) {
  return sep4 === "/" ? p : p.split(sep4).join("/");
}
function inside2(root, p) {
  if (p === root) return true;
  const rel = relative4(root, p);
  return rel !== "" && !rel.startsWith("..") && !isAbsolute4(rel);
}
async function scanWorkspace(rootDir, opts = {}) {
  const root = await fs3.realpath(rootDir);
  const exts = (opts.extensions ?? DEFAULT_EXTENSIONS).map((e) => e.toLowerCase());
  const files = [];
  let total = 0;
  let truncated = false;
  const queue = [root];
  while (queue.length > 0) {
    const dir = queue.shift();
    let entries;
    try {
      entries = await fs3.readdir(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
    for (const e of entries) {
      if (e.name.startsWith(".")) continue;
      const full = join5(dir, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) queue.push(full);
        continue;
      }
      if (!e.isFile()) continue;
      const lower = e.name.toLowerCase();
      if (!exts.some((x) => lower.endsWith(x)) || lower.endsWith(".d.ts") || /\.min\.\w+$/.test(lower)) continue;
      if (files.length >= LIMITS.maxFiles) {
        truncated = true;
        return { files, truncated };
      }
      let st;
      try {
        st = await fs3.stat(full);
      } catch {
        continue;
      }
      if (st.size > LIMITS.maxFileBytes) continue;
      if (total + st.size > LIMITS.maxTotalBytes) {
        truncated = true;
        return { files, truncated };
      }
      try {
        const content = await fs3.readFile(full, "utf8");
        total += st.size;
        files.push({ path: toPosix(relative4(root, full)), content });
      } catch {
        continue;
      }
    }
  }
  return { files, truncated };
}
var LocateInputError = class extends Error {
  constructor(message, code) {
    super(message);
    this.code = code;
    this.name = "LocateInputError";
  }
};
async function loadLocalMap(path, rootDir) {
  const root = await fs3.realpath(rootDir);
  const abs = isAbsolute4(path) ? path : resolve5(root, path);
  let real;
  try {
    real = await fs3.realpath(abs);
  } catch {
    throw new LocateInputError(`Source map file not found: ${path}`, "not_found");
  }
  if (!inside2(root, real)) throw new LocateInputError("The source map file must be inside the project folder.", "outside_workspace");
  const st = await fs3.stat(real);
  if (!st.isFile()) throw new LocateInputError(`Not a file: ${path}`, "not_found");
  if (st.size > LIMITS.maxMapBytes) throw new LocateInputError(`Source map file is larger than ${LIMITS.maxMapBytes / 1024 / 1024} MB: ${path}`, "too_large");
  let text = await fs3.readFile(real, "utf8");
  const mapDirAbs = resolve5(real, "..");
  if (!/\.map$/i.test(real)) {
    const url = findSourceMappingUrl(text);
    if (!url) throw new LocateInputError(`No sourceMappingURL comment in ${path}`, "bad_map");
    const inline = decodeDataUrl(url);
    if (inline !== null) text = inline;
    else {
      if (/^[a-z][a-z0-9+.-]*:/i.test(url)) throw new LocateInputError(`The source map of ${path} is not a local file (${url.slice(0, 80)})`, "bad_map");
      return loadLocalMap(toPosix(relative4(root, resolve5(mapDirAbs, decodeURIComponent(url.split(/[?#]/)[0])))), root);
    }
  }
  try {
    return { origin: toPosix(relative4(root, real)), map: parseSourceMap(text), mapDir: toPosix(relative4(root, mapDirAbs)) };
  } catch (err) {
    throw new LocateInputError(`${path}: ${err instanceof SourceMapError ? err.message : "could not read the source map"}`, "bad_map");
  }
}
function isLoopbackUrl(u) {
  let url;
  try {
    url = new URL(u);
  } catch {
    return false;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return false;
  if (url.username || url.password) return false;
  const h = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return h === "localhost" || h.endsWith(".localhost") || h === "::1" || /^127(?:\.\d{1,3}){3}$/.test(h);
}
var defaultFetchText = async (url) => {
  if (!isLoopbackUrl(url)) throw new LocateInputError("Only a development server on this computer (localhost) is allowed.", "not_loopback");
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), LIMITS.fetchTimeoutMs);
  try {
    const res = await fetch(url, { redirect: "error", signal: ctrl.signal });
    if (!res.ok) throw new LocateInputError(`${url} answered HTTP ${res.status}`, "fetch_failed");
    const len = Number(res.headers.get("content-length") ?? "0");
    if (len > LIMITS.maxMapBytes) throw new LocateInputError(`${url} is too large`, "too_large");
    const text = await res.text();
    if (text.length > LIMITS.maxMapBytes) throw new LocateInputError(`${url} is too large`, "too_large");
    return text;
  } catch (err) {
    if (err instanceof LocateInputError) throw err;
    throw new LocateInputError(`Could not read ${url} (is the development server running?)`, "fetch_failed");
  } finally {
    clearTimeout(timer);
  }
};
async function loadDevServerMaps(startUrl, fetchText = defaultFetchText) {
  if (!isLoopbackUrl(startUrl)) throw new LocateInputError("Only a development server on this computer (localhost) is allowed.", "not_loopback");
  const maps = [];
  const failed = [];
  const base = new URL(startUrl);
  const fromScript = async (scriptUrl) => {
    try {
      const code = await fetchText(scriptUrl);
      if (code.length > LIMITS.maxScriptBytes) throw new LocateInputError(`${scriptUrl} is too large`, "too_large");
      const ref = findSourceMappingUrl(code);
      if (!ref) return;
      const inline = decodeDataUrl(ref);
      const text = inline ?? await fetchSameOrigin(new URL(ref, scriptUrl).href);
      maps.push({ origin: scriptUrl, map: parseSourceMap(text), mapDir: null });
    } catch (err) {
      failed.push(`${scriptUrl}: ${err instanceof Error ? err.message : "error"}`);
    }
  };
  const fetchSameOrigin = async (u) => {
    if (new URL(u).origin !== base.origin || !isLoopbackUrl(u)) throw new LocateInputError("The source map is on another address; only the same development server is read.", "not_loopback");
    return fetchText(u);
  };
  const path = base.pathname.toLowerCase();
  if (path.endsWith(".map")) {
    try {
      maps.push({ origin: startUrl, map: parseSourceMap(await fetchText(startUrl)), mapDir: null });
    } catch (err) {
      failed.push(`${startUrl}: ${err instanceof Error ? err.message : "error"}`);
    }
    return { maps, failed };
  }
  if (/\.(?:m?js|cjs|jsx|tsx?|vue|svelte)$/.test(path)) {
    await fromScript(startUrl);
    return { maps, failed };
  }
  const html = await fetchText(startUrl);
  const srcs = [];
  const re = /<script\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi;
  let m;
  while ((m = re.exec(html)) !== null && srcs.length < LIMITS.maxScripts) {
    const raw = (m[1] ?? m[2] ?? m[3] ?? "").trim();
    if (!raw) continue;
    let u;
    try {
      u = new URL(raw, startUrl);
    } catch {
      continue;
    }
    if (u.origin !== base.origin) continue;
    if (!srcs.includes(u.href)) srcs.push(u.href);
  }
  for (const s of srcs) await fromScript(s);
  return { maps, failed };
}
function normalizeSourcePath(source, ctx) {
  let s = source.trim();
  if (!s) return null;
  s = s.replace(/[?#].*$/, "");
  if (/(?:^|\/)node_modules\//.test(s) || /^webpack\/(?:runtime|bootstrap)/.test(s.replace(/^webpack:\/\/[^/]*\//, ""))) return null;
  let projectRelative = false;
  if (/^webpack:\/\//.test(s)) {
    s = s.replace(/^webpack:\/\/[^/]*\//, "");
    projectRelative = true;
  } else if (/^file:\/\//.test(s)) {
    try {
      s = decodeURIComponent(new URL(s).pathname);
    } catch {
      return null;
    }
  } else if (/^https?:\/\//i.test(s)) {
    try {
      s = decodeURIComponent(new URL(s).pathname);
    } catch {
      return null;
    }
  } else if (/^[a-z][a-z0-9+.-]*:/i.test(s)) {
    s = s.replace(/^[a-z][a-z0-9+.-]*:\/*/i, "");
  }
  if (s.startsWith("/@fs/")) s = s.slice(4);
  if (/^webpack\/(?:runtime|bootstrap)/.test(s) || s.startsWith("(webpack)")) return null;
  const rootPosix = toPosix(ctx.root);
  if (s.startsWith("/") || /^[A-Za-z]:[\\/]/.test(s)) {
    const absPosix = toPosix(s);
    if (absPosix.startsWith(`${rootPosix}/`)) return absPosix.slice(rootPosix.length + 1);
    s = absPosix.replace(/^\/+/, "");
    return cleanRel(s);
  }
  if (!projectRelative && ctx.mapDir !== null && (s.startsWith("../") || s.startsWith("./"))) {
    const joined = toPosix(relative4(ctx.root, resolve5(ctx.root, ctx.mapDir, s)));
    if (!joined.startsWith("..")) return cleanRel(joined);
  }
  return cleanRel(s);
}
function cleanRel(s) {
  const parts = [];
  for (const p of s.split("/")) {
    if (p === "" || p === ".") continue;
    if (p === "..") {
      parts.pop();
      continue;
    }
    parts.push(p);
  }
  if (parts.length === 0 || parts.includes("node_modules")) return null;
  return parts.join("/");
}
function matchWorkspacePath(normalized, workspacePaths) {
  const set = new Set(workspacePaths);
  if (set.has(normalized)) return normalized;
  const want = normalized.split("/");
  let best = null;
  let bestLen = 0;
  let tie = false;
  for (const p of workspacePaths) {
    const have = p.split("/");
    let k = 0;
    while (k < want.length && k < have.length && want[want.length - 1 - k] === have[have.length - 1 - k]) k++;
    if (k === 0) continue;
    if (k > bestLen) {
      best = p;
      bestLen = k;
      tie = false;
    } else if (k === bestLen) tie = true;
  }
  if (!best || tie) return null;
  if (bestLen < 2 && want.length > 1) {
    return workspacePaths.filter((p) => p.split("/").pop() === want[want.length - 1]).length === 1 ? best : null;
  }
  return best;
}

// ../mcp-server/src/locate/index.ts
var LOCATE_RESULT_SCHEMA = "accessfy.locate-source/1";
function hintsOf(input2) {
  const parts = [];
  if (input2.text?.trim()) parts.push({ ...emptyHints(), text: input2.text.trim().slice(0, 120) });
  if (input2.html?.trim()) parts.push(hintsFromHtml(input2.html));
  if (input2.selector?.trim()) parts.push(hintsFromSelector(input2.selector));
  if (input2.xpath?.trim()) parts.push(hintsFromXPath(input2.xpath));
  return mergeHints(...parts);
}
function fromMatch(c) {
  return {
    file: c.path,
    line: c.line,
    column: c.column,
    confidence: c.confidence,
    score: c.score,
    via: "heuristic",
    inWorkspace: c.inWorkspace,
    framework: c.framework,
    reasons: c.reasons.map((r) => r.detail),
    snippet: c.snippet
  };
}
function snippetAt(content, line) {
  if (!content) return "";
  return (content.split(/\r?\n/)[line - 1] ?? "").trim().slice(0, 200);
}
async function locateSource(input2, deps = {}) {
  const root = await fs4.realpath(deps.root ?? process.cwd());
  const max = Math.min(Math.max(Math.trunc(input2.max ?? 5), 1), 20);
  const hints = hintsOf(input2);
  const notes = [];
  const loaded = [];
  const failed = [];
  for (const p of input2.sourceMaps ?? []) {
    try {
      loaded.push(await loadLocalMap(p, root));
    } catch (err) {
      if (err instanceof LocateInputError && err.code === "outside_workspace") throw err;
      failed.push(err instanceof Error ? err.message : String(err));
    }
  }
  for (const u of input2.devServerUrls ?? []) {
    try {
      const r = await loadDevServerMaps(u, deps.fetchText ?? defaultFetchText);
      loaded.push(...r.maps);
      failed.push(...r.failed);
    } catch (err) {
      if (err instanceof LocateInputError && err.code === "not_loopback") throw err;
      failed.push(err instanceof Error ? err.message : String(err));
    }
  }
  if (isEmptyHints(hints) && !input2.generated) {
    throw new LocateInputError("Give the element to look for: a CSS selector, an XPath, the element's HTML or its text.", "no_hints");
  }
  const scan = deps.files ? { files: deps.files, truncated: false } : await scanWorkspace(root, { extensions: input2.extensions });
  if (scan.truncated) notes.push("The project is large: only part of it was searched. Run the command from the folder of the app.");
  const wsPaths = scan.files.map((f) => f.path);
  const byPath = new Map(scan.files.map((f) => [f.path, f]));
  const inBundle = /* @__PURE__ */ new Set();
  const virtual = [];
  const mapSourceToWs = (lm, source) => {
    const n = normalizeSourcePath(source, { root, mapDir: lm.mapDir });
    return n ? matchWorkspacePath(n, wsPaths) : null;
  };
  for (const lm of loaded) {
    for (const e of lm.map.sources()) {
      const ws = mapSourceToWs(lm, e.source);
      if (ws) inBundle.add(ws);
      else if (e.content) {
        const n = normalizeSourcePath(e.source, { root, mapDir: lm.mapDir });
        if (n && /\.(?:tsx|jsx|vue|svelte|astro|html)$/i.test(n) && !virtual.some((v) => v.path === n)) virtual.push({ path: n, content: e.content, inWorkspace: false });
      }
    }
  }
  const candidates = [];
  if (hints.inspector) {
    const t = hints.inspector;
    const n = normalizeSourcePath(t.file, { root, mapDir: null });
    const ws = n ? matchWorkspacePath(n, wsPaths) : null;
    if (ws || n) {
      candidates.push({
        file: ws ?? n,
        line: t.line,
        column: t.column ?? 1,
        confidence: ws ? 1 : 0.6,
        score: 100,
        via: "inspector-attribute",
        inWorkspace: !!ws,
        framework: frameworkOf(ws ?? n, byPath.get(ws ?? "")?.content ?? ""),
        reasons: [`source trace attribute ${t.attribute}`],
        snippet: snippetAt(byPath.get(ws ?? "")?.content, t.line)
      });
    }
  }
  if (input2.generated) {
    const g = input2.generated;
    if (loaded.length === 0) notes.push("A generated position was given but no source map could be read; only the element hints were used.");
    const pick = g.file ? loaded.filter((l) => l.origin.endsWith(g.file) || l.map.file !== null && g.file.endsWith(l.map.file)) : [];
    for (const lm of pick.length ? pick : loaded) {
      const pos = lm.map.originalPositionFor(g.line, Math.max(0, g.column - 1));
      if (!pos) continue;
      const ws = mapSourceToWs(lm, pos.source);
      const n = normalizeSourcePath(pos.source, { root, mapDir: lm.mapDir });
      if (!ws && !n) continue;
      const content = ws ? byPath.get(ws)?.content : lm.map.sources().find((s) => s.source === pos.source)?.content ?? void 0;
      candidates.push({
        file: ws ?? n,
        line: pos.line,
        column: pos.column + 1,
        confidence: ws ? 0.95 : 0.7,
        score: 50,
        via: "source-map",
        inWorkspace: !!ws,
        framework: frameworkOf(ws ?? n, content ?? ""),
        reasons: [`source map ${lm.origin}${pos.name ? ` (name "${pos.name}")` : ""}`],
        snippet: snippetAt(content, pos.line)
      });
      break;
    }
  }
  if (!isEmptyHints(hints)) {
    const files = [
      ...scan.files.map((f) => ({ path: f.path, content: f.content, inWorkspace: true, inBundle: inBundle.has(f.path) })),
      ...virtual
    ];
    for (const m of matchFiles(files, hints, { max: max + 2 })) {
      if (candidates.some((c) => c.file === m.path && Math.abs(c.line - m.line) < 3)) continue;
      candidates.push(fromMatch(m));
    }
  }
  candidates.sort((a, b) => b.score - a.score);
  if (candidates.length === 0) {
    notes.push(
      scan.files.length === 0 ? "No component files (.tsx, .jsx, .vue, .svelte) were found in this folder. Run the command from the project folder." : "No matching source was found. Give more of the element (its HTML or text), or a source map of the page."
    );
  }
  return {
    schema: LOCATE_RESULT_SCHEMA,
    candidates: candidates.slice(0, max),
    hints: {
      tag: hints.tag,
      id: hints.id,
      classes: hints.classes.map((c) => c.module ? `${c.module}.${c.name}` : c.name),
      attributes: hints.attributes,
      text: hints.text
    },
    scannedFiles: scan.files.length + virtual.length,
    truncated: scan.truncated,
    sourceMaps: { loaded: loaded.map((l) => l.origin), failed },
    notes
  };
}

// ../mcp-server/src/fixpr/apply.ts
var LOCATE_MIN_CONFIDENCE = 0.8;
var EXACT_EXTS = /\.(?:html?|vue|svelte|astro)$/i;
var JSX_EXTS = /\.(?:tsx|jsx)$/i;
function norm(s) {
  return s.replace(/\s+/g, " ").replace(/\s*(\/?>)/g, "$1").trim();
}
function parseOpenTag(html) {
  const m = /^\s*<([A-Za-z][\w:-]*)((?:[^>"']|"[^"]*"|'[^']*')*?)\s*(\/?)>/.exec(html);
  if (!m) return null;
  const attrs = [];
  const re = /([^\s"'=<>\/`]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let a;
  const body = m[2] ?? "";
  while ((a = re.exec(body)) !== null) attrs.push([a[1].toLowerCase(), a[2] ?? a[3] ?? a[4] ?? null]);
  const name = m[1].toLowerCase();
  let inner = html.slice(m[0].length);
  const close = new RegExp(`</${name}\\s*>\\s*$`, "i");
  inner = inner.replace(close, "");
  return { name, attrs, inner: norm(inner) };
}
function attributeChange(before, after) {
  const a = parseOpenTag(before);
  const b = parseOpenTag(after);
  if (!a || !b) return null;
  const old = new Map(a.attrs);
  const neu = new Map(b.attrs);
  const set = [];
  for (const [k, v] of neu) if (!old.has(k) || old.get(k) !== v) set.push([k, v]);
  const removed = [...old.keys()].filter((k) => !neu.has(k));
  return { set, removed, contentChanged: a.inner !== b.inner, tagChanged: a.name !== b.name };
}
var JSX_NAMES = {
  class: "className",
  for: "htmlFor",
  tabindex: "tabIndex",
  readonly: "readOnly",
  maxlength: "maxLength",
  minlength: "minLength",
  autocomplete: "autoComplete",
  autofocus: "autoFocus",
  contenteditable: "contentEditable",
  srcset: "srcSet",
  crossorigin: "crossOrigin",
  colspan: "colSpan",
  rowspan: "rowSpan",
  enterkeyhint: "enterKeyHint",
  inputmode: "inputMode",
  accesskey: "accessKey"
};
function attrNameFor(file, name) {
  return JSX_EXTS.test(file) ? JSX_NAMES[name] ?? name : name;
}
function escAttr(v) {
  return v.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
}
function findTagEnd(content, start) {
  let depth = 0;
  let quote = null;
  for (let i = start + 1; i < content.length; i++) {
    const ch = content[i];
    if (quote) {
      if (ch === "\\") i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") quote = ch;
    else if (ch === "{") depth++;
    else if (ch === "}") depth = Math.max(0, depth - 1);
    else if (ch === ">" && depth === 0 && content[i - 1] !== "=") return i;
  }
  return -1;
}
function sourceAttrs(content, start, end) {
  const out = [];
  let i = start + 1;
  while (i < end && /[\w:.-]/.test(content[i])) i++;
  while (i < end) {
    while (i < end && /\s/.test(content[i])) i++;
    if (i >= end || content[i] === "/") break;
    if (content[i] === "{") {
      const close = findBrace(content, i);
      out.push({ name: "{...}", valueStart: i, valueEnd: close + 1, dynamic: true });
      i = close + 1;
      continue;
    }
    let n = "";
    while (i < end && !/[\s=/>]/.test(content[i])) n += content[i++];
    while (i < end && /\s/.test(content[i])) i++;
    if (content[i] !== "=") {
      out.push({ name: n, valueStart: null, valueEnd: null, dynamic: false });
      continue;
    }
    i++;
    while (i < end && /\s/.test(content[i])) i++;
    const q = content[i];
    const vs = i;
    let ve;
    let dynamic = false;
    if (q === '"' || q === "'") {
      ve = content.indexOf(q, i + 1) + 1;
    } else if (q === "{") {
      ve = findBrace(content, i) + 1;
      dynamic = !/^\{\s*(["'])[^"'{}]*\1\s*\}$/.test(content.slice(i, ve));
    } else {
      while (i < end && !/[\s>]/.test(content[i])) i++;
      ve = i;
    }
    if (n.startsWith(":") || n.startsWith("v-bind:") || n.startsWith("@") || n.startsWith("on:") || n.startsWith("bind:")) dynamic = true;
    out.push({ name: n, valueStart: vs, valueEnd: ve, dynamic });
    i = ve;
  }
  return out;
}
function findBrace(s, start) {
  let depth = 0;
  let quote = null;
  for (let i = start; i < s.length; i++) {
    const ch = s[i];
    if (quote) {
      if (ch === "\\") i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") quote = ch;
    else if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return s.length - 1;
}
function offsetOf(content, line, column) {
  let off = 0;
  for (let l = 1; l < line; l++) {
    const nl2 = content.indexOf("\n", off);
    if (nl2 < 0) return content.length;
    off = nl2 + 1;
  }
  return off + Math.max(0, column - 1);
}
function patchOpenTag(file, content, tagStart, change) {
  const end = findTagEnd(content, tagStart);
  if (end < 0) return { reason: "not_found" };
  const attrs = sourceAttrs(content, tagStart, end);
  const jsx = JSX_EXTS.test(file);
  const edits = [];
  const inserts = [];
  for (const [rawName, value] of change.set) {
    const name = attrNameFor(file, rawName);
    const existing = attrs.find((a) => a.name === name || a.name === rawName || a.name === `:${rawName}` || a.name === `v-bind:${rawName}`);
    const literal = value === null || value === "" ? jsx ? `{true}` : null : `"${escAttr(value)}"`;
    if (existing) {
      if (existing.dynamic) return { reason: "dynamic_value" };
      if (existing.valueStart === null || existing.valueEnd === null) {
        if (literal === null || literal === "{true}") continue;
        const at = content.indexOf(existing.name, tagStart) + existing.name.length;
        edits.push({ at, to: at, text: `=${literal}` });
      } else {
        edits.push({ at: existing.valueStart, to: existing.valueEnd, text: literal ?? '""' });
      }
    } else {
      inserts.push(literal === null ? name : literal === "{true}" ? name : `${name}=${literal}`);
    }
  }
  let out = content;
  for (const e of edits.sort((a, b) => b.at - a.at)) out = out.slice(0, e.at) + e.text + out.slice(e.to);
  if (inserts.length) {
    const end2 = findTagEnd(out, tagStart);
    let at = end2;
    if (out[end2 - 1] === "/") at = end2 - 1;
    const tagText = out.slice(tagStart, at);
    const multiline = /\n\s*[^\s]/.test(tagText);
    let insertion;
    if (multiline) {
      const lastAttrIndent = /\n([ \t]+)[^\n]*$/.exec(tagText.replace(/\s+$/, ""))?.[1] ?? "  ";
      const trimmedEnd = at - (tagText.length - tagText.replace(/\s+$/, "").length);
      insertion = inserts.map((x) => `
${lastAttrIndent}${x}`).join("");
      out = out.slice(0, trimmedEnd) + insertion + out.slice(trimmedEnd);
    } else {
      const trimmedEnd = at - (tagText.length - tagText.replace(/\s+$/, "").length);
      insertion = inserts.map((x) => ` ${x}`).join("");
      out = out.slice(0, trimmedEnd) + insertion + out.slice(trimmedEnd);
    }
  }
  return { content: out };
}
function lineOf(content, offset) {
  let n = 1;
  for (let i = 0; i < offset && i < content.length; i++) if (content.charCodeAt(i) === 10) n++;
  return n;
}
function findLoose(hay, needle) {
  const tokens = needle.trim().split(/\s+/).map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  if (tokens.length === 0 || needle.trim().length < 8) return [];
  const re = new RegExp(tokens.join("\\s+"), "g");
  const out = [];
  let m;
  while ((m = re.exec(hay)) !== null && out.length < 3) {
    out.push({ start: m.index, end: m.index + m[0].length });
    if (m[0].length === 0) re.lastIndex++;
  }
  return out;
}
var A11Y_ATTRS = /^(?:alt|aria-[a-z-]+|role|lang|title|for|scope|headers|autocomplete|label)$/;
var JSX_TO_HTML = Object.fromEntries(Object.entries(JSX_NAMES).map(([h, j]) => [j.toLowerCase(), h]));
function htmlNameOf(sourceName) {
  const n = sourceName.replace(/^(?::|v-bind:)/, "").toLowerCase();
  return JSX_TO_HTML[n] ?? n;
}
function stripTags(s) {
  return s.replace(/<[^>]*>/g, " ").replace(/&nbsp;/g, " ").replace(/\s+/g, " ").trim();
}
async function applyFromFixOnly(issue, code, files, root) {
  const fix = parseOpenTag(code);
  if (!fix) return { reason: "tag_mismatch" };
  const kept = fix.attrs.filter(([k]) => !A11Y_ATTRS.test(k));
  const probe = `<${fix.name}${kept.map(([k, v]) => v === null ? ` ${k}` : ` ${k}="${v.replace(/"/g, "&quot;")}"`).join("")}>${fix.inner}</${fix.name}>`;
  const located = await locateSource({ html: probe, selector: issue.selector ?? void 0, max: 2 }, { root, files: [...files].map(([path, content2]) => ({ path, content: content2 })) });
  const top = located.candidates[0];
  const second = located.candidates[1];
  if (!top || !top.inWorkspace) return { reason: "not_found" };
  if (top.confidence < LOCATE_MIN_CONFIDENCE) return { reason: "low_confidence", file: top.file, line: top.line };
  if (second && second.score >= top.score * 0.9) return { reason: "ambiguous", file: top.file, line: top.line };
  const content = files.get(top.file);
  const tagRe = new RegExp(`<${fix.name}(?=[\\s>/])`, "g");
  tagRe.lastIndex = offsetOf(content, top.line, top.column);
  const m = tagRe.exec(content);
  if (!m || lineOf(content, m.index) > top.line + 1) return { reason: "tag_mismatch", file: top.file, line: top.line };
  const end = findTagEnd(content, m.index);
  if (end < 0) return { reason: "not_found", file: top.file, line: top.line };
  const src = new Map(sourceAttrs(content, m.index, end).map((a) => [htmlNameOf(a.name), a]));
  const set = [];
  for (const [k, v] of fix.attrs) {
    const have = src.get(k);
    if (!A11Y_ATTRS.test(k)) {
      if (!have) return { reason: "unsupported_change", file: top.file, line: top.line };
      continue;
    }
    if (!have) {
      set.push([k, v]);
      continue;
    }
    if (have.dynamic) continue;
    const current2 = have.valueStart !== null && have.valueEnd !== null ? content.slice(have.valueStart, have.valueEnd).replace(/^\{?\s*["'`]?|["'`]?\s*\}?$/g, "") : "";
    if (current2 === (v ?? "")) continue;
    if (current2 === "") set.push([k, v]);
    else return { reason: "unsupported_change", file: top.file, line: top.line };
  }
  const text = stripTags(fix.inner);
  if (text) {
    const close = content.indexOf(`</${fix.name}`, end);
    const window = stripTags(content.slice(end + 1, close > end ? close : end + 400));
    if (!window.includes(text)) return { reason: "content_change", file: top.file, line: top.line };
  }
  if (set.length === 0) return { status: "no_fix", reason: "no_fix", file: top.file, line: top.line };
  const patched = patchOpenTag(top.file, content, m.index, { set, removed: [], contentChanged: false, tagChanged: false });
  if ("reason" in patched) return { reason: patched.reason, file: top.file, line: top.line };
  return { file: top.file, line: lineOf(content, m.index), content: patched.content };
}
async function applyFixes(items, deps) {
  const files = new Map(deps.files.map((f) => [f.path, f.content]));
  const changed = /* @__PURE__ */ new Map();
  const outcomes = [];
  const view = () => [...files].map(([path, content]) => ({ path, content }));
  for (const { issue, fix } of items) {
    const base = {
      issueId: issue.id,
      ruleId: issue.ruleId,
      wcag: issue.wcag,
      severity: issue.severity,
      title: issue.title,
      selector: issue.selector,
      status: "manual",
      aiGenerated: fix?.aiGenerated
    };
    const code = fix?.fixCode?.trim() ?? "";
    if (!fix || fix.status !== "fixed" || !code) {
      outcomes.push({ ...base, status: "no_fix", reason: "no_fix" });
      continue;
    }
    base.fixCode = code.length > 1500 ? `${code.slice(0, 1500)}\u2026` : code;
    const element = issue.element?.trim() ?? "";
    if (!element) {
      const r = await applyFromFixOnly(issue, code, files, deps.root);
      if ("content" in r) {
        files.set(r.file, r.content);
        changed.set(r.file, r.content);
        outcomes.push({ ...base, status: "applied", method: "attributes", file: r.file, line: r.line });
      } else outcomes.push({ ...base, status: r.status ?? "manual", reason: r.reason, ...r.file ? { file: r.file, line: r.line } : {} });
      continue;
    }
    const hits = [];
    for (const [path, content2] of files) {
      if (!EXACT_EXTS.test(path)) continue;
      for (const h of findLoose(content2, element)) hits.push({ file: path, ...h });
      if (hits.length > 1) break;
    }
    if (hits.length === 1) {
      const h = hits[0];
      const content2 = files.get(h.file);
      const updated = content2.slice(0, h.start) + code + content2.slice(h.end);
      files.set(h.file, updated);
      changed.set(h.file, updated);
      outcomes.push({ ...base, status: "applied", method: "exact", file: h.file, line: lineOf(content2, h.start) });
      continue;
    }
    if (hits.length > 1) {
      outcomes.push({ ...base, reason: "ambiguous" });
      continue;
    }
    const change = attributeChange(element, code);
    if (!change || change.tagChanged) {
      outcomes.push({ ...base, reason: "tag_mismatch" });
      continue;
    }
    if (change.removed.length) {
      outcomes.push({ ...base, reason: "removes_attribute" });
      continue;
    }
    if (change.contentChanged) {
      outcomes.push({ ...base, reason: "content_change" });
      continue;
    }
    if (change.set.length === 0) {
      outcomes.push({ ...base, status: "no_fix", reason: "no_fix" });
      continue;
    }
    const located = await locateSource({ html: element, selector: issue.selector ?? void 0, max: 2 }, { root: deps.root, files: view() });
    const top = located.candidates[0];
    const second = located.candidates[1];
    if (!top || !top.inWorkspace) {
      outcomes.push({ ...base, reason: "not_found" });
      continue;
    }
    if (top.confidence < LOCATE_MIN_CONFIDENCE || second && second.score >= top.score * 0.9) {
      outcomes.push({ ...base, reason: top.confidence < LOCATE_MIN_CONFIDENCE ? "low_confidence" : "ambiguous", file: top.file, line: top.line });
      continue;
    }
    const content = files.get(top.file);
    const tagName = parseOpenTag(element)?.name ?? "";
    const at = offsetOf(content, top.line, top.column);
    const tagRe = new RegExp(`<${tagName}(?=[\\s>/])`, "g");
    tagRe.lastIndex = at;
    const m = tagRe.exec(content);
    if (!m || lineOf(content, m.index) > top.line + 1) {
      outcomes.push({ ...base, reason: "tag_mismatch", file: top.file, line: top.line });
      continue;
    }
    const patched = patchOpenTag(top.file, content, m.index, change);
    if ("reason" in patched) {
      outcomes.push({ ...base, reason: patched.reason, file: top.file, line: top.line });
      continue;
    }
    files.set(top.file, patched.content);
    changed.set(top.file, patched.content);
    outcomes.push({ ...base, status: "applied", method: "attributes", file: top.file, line: lineOf(content, m.index) });
  }
  return { changed, outcomes };
}

// ../mcp-server/src/fixpr/body.ts
var FIX_PR_MARKER = "<!-- accessfy-fix-pr -->";
var FIX_RECHECK_MARKER = "<!-- accessfy-fix-recheck -->";
var LOGO_LIGHT_URL = "https://accessfy.ai/logo/accessfy-logo1.svg";
var LOGO_DARK_URL = "https://accessfy.ai/logo/accessfy-logo2.svg";
var MAX_BODY_CHARS = 6e4;
var SEVERITY_LABEL = { critical: "Critical", serious: "Serious", moderate: "Moderate", minor: "Minor" };
var SEVERITY_RANK = { critical: 0, serious: 1, moderate: 2, minor: 3 };
var REASON_TEXT = {
  no_fix: "Accessfy has no automatic fix for this rule.",
  no_element: "The scanned element was not recorded, so the source could not be matched.",
  not_found: "The element was not found in this repository's source files.",
  ambiguous: "The element matches more than one place; pick the right one.",
  content_change: "The fix changes the element's content, not only its attributes.",
  removes_attribute: "The fix removes an attribute; check that nothing depends on it.",
  dynamic_value: "The attribute is set by code (a variable or expression).",
  low_confidence: "The source match is not certain enough to change it automatically.",
  tag_mismatch: "The fix changes the element type or the source uses a component.",
  unsupported_change: "The fix changes more than accessibility attributes (for example styles, classes or text)."
};
function maskTokens(s) {
  return s.replace(/\bafy_(?:live|test)_[A-Za-z0-9_-]{8,}/g, "afy_***").replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}/g, "gh*_***").replace(/\bgithub_pat_[A-Za-z0-9_]{20,}/g, "github_pat_***").replace(/\bBearer\s+[A-Za-z0-9._~+/-]{12,}=*/gi, "Bearer ***");
}
function cell2(s, max = 120) {
  const t = maskTokens(String(s ?? "")).replace(/\s+/g, " ").trim();
  const cut = t.length > max ? `${t.slice(0, max - 1)}\u2026` : t;
  return cut.replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/`/g, "'") || "\u2014";
}
function fence(code, lang = "html") {
  const body = maskTokens(code);
  const longest = Math.max(2, ...[...body.matchAll(/`+/g)].map((m) => m[0].length));
  const f = "`".repeat(longest + 1);
  return `${f}${lang}
${body}
${f}`;
}
function logoMarkdown() {
  return `<picture><source media="(prefers-color-scheme: dark)" srcset="${LOGO_DARK_URL}"><img alt="accessfy.ai" src="${LOGO_LIGHT_URL}" width="120"></picture>`;
}
function bySeverity(a, b) {
  return (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) || (a.wcag ?? "").localeCompare(b.wcag ?? "", "en", { numeric: true });
}
function where(o) {
  return o.file ? `\`${o.file.replace(/`/g, "'")}${o.line ? `:${o.line}` : ""}\`` : "\u2014";
}
function fixPrTitle(outcomes) {
  const n = outcomes.filter((o) => o.status === "applied").length;
  return `Accessibility: fix ${n} issue${n === 1 ? "" : "s"} found by Accessfy`;
}
function fixPrBody(outcomes, ctx) {
  const applied = outcomes.filter((o) => o.status === "applied").sort(bySeverity);
  const manual = outcomes.filter((o) => o.status === "manual").sort(bySeverity);
  const noFix = outcomes.filter((o) => o.status === "no_fix").length;
  const dash = (ctx.dashboardUrl ?? "https://app.accessfy.ai").replace(/\/+$/, "");
  const lines = [logoMarkdown(), "", "## Accessibility fixes", ""];
  const pageList = ctx.pages.slice(0, 5).map((p) => `\`${p.replace(/`/g, "'")}\``).join(", ") + (ctx.pages.length > 5 ? ` and ${ctx.pages.length - 5} more` : "");
  lines.push(
    `Accessfy checked ${pageList || "your pages"} and prepared fixes with Accessfy Code Fix. **${applied.length} applied** in this branch, **${manual.length} need a person**${noFix ? `, ${noFix} have no automatic fix` : ""}.`,
    ""
  );
  if (applied.length) {
    lines.push(`### Applied (${applied.length})`, "", "| Severity | WCAG | Issue | Changed in |", "|---|---|---|---|");
    for (const o of applied) lines.push(`| ${SEVERITY_LABEL[o.severity] ?? "Minor"} | ${cell2(o.wcag, 12)} | ${cell2(o.title)}${o.aiGenerated ? " (AI)" : ""} | ${where(o)} |`);
    lines.push("");
  }
  if (manual.length) {
    lines.push(`### Needs a person (${manual.length})`, "");
    for (const o of manual.slice(0, 30)) {
      lines.push(
        "<details>",
        `<summary><b>${SEVERITY_LABEL[o.severity] ?? "Minor"}</b> \xB7 WCAG ${cell2(o.wcag, 12)} \xB7 ${cell2(o.title, 100)}</summary>`,
        "",
        `${o.reason ? REASON_TEXT[o.reason] : ""}${o.file ? ` Likely source: ${where(o)}.` : ""}${o.selector ? ` Element: \`${cell2(o.selector, 160)}\`.` : ""}`,
        "",
        ...o.fixCode ? ["Suggested HTML:", "", fence(o.fixCode), ""] : [],
        "</details>",
        ""
      );
    }
    if (manual.length > 30) lines.push(`\u2026and ${manual.length - 30} more in the accessfy.ai dashboard.`, "");
  }
  lines.push(
    "### Before you merge",
    "",
    "- Review every change. Fixes marked **(AI)** were drafted by AI and checked by Accessfy; read them like any other code.",
    "- Accessfy checks this pull request again and posts the result as a comment.",
    "- Automated checks find only part of WCAG problems; keyboard and screen reader checks still need a person.",
    "",
    ...ctx.auditIds.length ? [`Audit: ${ctx.auditIds.slice(0, 3).map((id) => `[${id}](${dash}/audits/${encodeURIComponent(id)})`).join(", ")}`, ""] : [],
    `<sub>Prepared by ${cell2(ctx.via, 40)}. No keys, tokens or logs are included in this pull request.</sub>`,
    "",
    FIX_PR_MARKER
  );
  const body = lines.join("\n");
  return body.length <= MAX_BODY_CHARS ? body : `${body.slice(0, MAX_BODY_CHARS - 120)}

\u2026shortened. See the accessfy.ai dashboard for the full list.

${FIX_PR_MARKER}`;
}
function score(v) {
  return typeof v === "number" && Number.isFinite(v) ? (Math.round(v * 10) / 10).toString() : "\u2014";
}
function recheckComment(pages, opts) {
  const lines = [logoMarkdown(), "", "### Accessfy recheck", ""];
  if (opts.note) lines.push(cell2(opts.note, 400), "");
  lines.push("| Page | Score before | Score after | Violations before | Violations after |", "|---|---:|---:|---:|---:|");
  for (const p of pages) {
    if (p.error) {
      lines.push(`| \`${cell2(p.url, 80)}\` | ${score(p.before?.score)} | \u2014 | ${p.before?.violations ?? "\u2014"} | ${cell2(p.error, 80)} |`);
      continue;
    }
    const b = p.before?.violations;
    const a = p.after?.violations;
    const delta = typeof a === "number" && typeof b === "number" && a !== b ? ` (${a < b ? "\u2212" : "+"}${Math.abs(a - b)})` : "";
    lines.push(`| \`${cell2(p.url, 80)}\` | ${score(p.before?.score)} | ${score(p.after?.score)} | ${b ?? "\u2014"} | ${a ?? "\u2014"}${delta} |`);
  }
  lines.push(
    "",
    `${opts.applied !== void 0 ? `${opts.applied} fix${opts.applied === 1 ? "" : "es"} applied in this branch. ` : ""}Scores are counted the same way as in the Accessfy Chrome extension.`
  );
  return lines.join("\n");
}
function commitMessage(outcomes) {
  const applied = outcomes.filter((o) => o.status === "applied").sort(bySeverity);
  const list = applied.slice(0, 20).map((o) => `- WCAG ${o.wcag ?? "?"}: ${maskTokens(o.title).replace(/\s+/g, " ").slice(0, 90)} (${o.file ?? "?"})`);
  return [fixPrTitle(outcomes), "", ...list, ...applied.length > 20 ? [`- \u2026and ${applied.length - 20} more`] : []].join("\n");
}
function fixBranchName(now, seed) {
  const d = now.toISOString().slice(0, 10).replace(/-/g, "");
  const s = seed.replace(/[^A-Za-z0-9]/g, "").slice(0, 8).toLowerCase() || "run";
  return `accessfy/fix-${d}-${s}`;
}

// ../mcp-server/src/fixpr/panel.ts
var FixPanelError = class extends Error {
  constructor(message, code) {
    super(message);
    this.code = code;
    this.name = "FixPanelError";
  }
};
var SEVERITIES3 = /* @__PURE__ */ new Set(["critical", "serious", "moderate", "minor"]);
var ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
function explain2(status, what) {
  if (status === 401) return new FixPanelError(`accessfy.ai did not accept the API key (${what}). Check ACCESSFY_API_KEY: it needs the audit:ci scope.`, "auth");
  if (status === 402 || status === 403) {
    return new FixPanelError(`Fix pull requests use Accessfy Code Fix, which needs the Team plan or higher and an API key with the audit:ci scope (${what}). See https://accessfy.ai/pricing.`, "plan");
  }
  if (status === 404) return new FixPanelError(`The audit was not found in your accessfy.ai account (${what}). Scan the page again and use the new audit.`, "not_found");
  if (status === 429) return new FixPanelError(`Too many fix requests right now (${what}). Wait a few minutes and try again.`, "rate_limited");
  return new FixPanelError(`accessfy.ai could not answer (${what}). Try again in a few minutes.`, "unavailable");
}
function asIssue(v) {
  if (!v || typeof v !== "object") return null;
  const r = v;
  if (typeof r.id !== "string" || !ID_RE.test(r.id)) return null;
  const s = (x) => typeof x === "string" ? x : null;
  return {
    id: r.id,
    ruleId: s(r.ruleId),
    wcag: s(r.wcag),
    level: s(r.level),
    severity: SEVERITIES3.has(String(r.severity)) ? r.severity : "minor",
    kind: r.kind === "violation" || r.kind === "review" || r.kind === "advisory" ? r.kind : void 0,
    title: s(r.title) ?? "",
    selector: s(r.selector),
    element: s(r.element),
    pageUrl: s(r.pageUrl),
    remediation: s(r.remediation)
  };
}
var FixPanelClient = class {
  constructor(opts) {
    this.opts = opts;
    this.base = opts.apiUrl.replace(/\/+$/, "");
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.timeoutMs = opts.timeoutMs ?? 22e4;
  }
  base;
  fetchImpl;
  timeoutMs;
  async request(method, path, what) {
    let res;
    try {
      res = await this.fetchImpl(`${this.base}${path}`, {
        method,
        headers: { Authorization: `Bearer ${this.opts.apiKey}`, Accept: "application/json", ...method === "POST" ? { "Content-Type": "application/json" } : {} },
        ...method === "POST" ? { body: "{}" } : {},
        redirect: "error",
        signal: AbortSignal.timeout(this.timeoutMs)
      });
    } catch {
      throw new FixPanelError(`Could not reach accessfy.ai (${what}). Check the network and try again.`, "unavailable");
    }
    if (!res.ok) throw explain2(res.status, what);
    try {
      return await res.json();
    } catch {
      throw new FixPanelError(`accessfy.ai sent an answer that could not be read (${what}).`, "bad_response");
    }
  }
  /** Denetimin tüm bulguları (sayfalı; en çok 10 sayfa × 100). */
  async listIssues(auditId) {
    if (!ID_RE.test(auditId)) throw new FixPanelError("The audit id is not valid.", "not_found");
    const out = [];
    let cursor = null;
    for (let page2 = 0; page2 < 10; page2++) {
      const q = `limit=100${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`;
      const body = await this.request("GET", `/api/v1/audits/${auditId}/issues?${q}`, "issue list");
      if (!Array.isArray(body?.data)) throw new FixPanelError("accessfy.ai sent an issue list that could not be read.", "bad_response");
      for (const x of body.data) {
        const i = asIssue(x);
        if (i) out.push(i);
      }
      cursor = typeof body.nextCursor === "string" && body.nextCursor ? body.nextCursor : null;
      if (!cursor) break;
    }
    return out;
  }
  /** Tek bulgu için Code Fix (sunucuda üretilir ve denetime kaydedilir). */
  async requestFix(auditId, issueId) {
    if (!ID_RE.test(auditId) || !ID_RE.test(issueId)) throw new FixPanelError("The audit or issue id is not valid.", "not_found");
    const r = await this.request("POST", `/api/v1/audits/${auditId}/issues/${issueId}/fix`, `fix for issue ${issueId}`);
    const fix = r && typeof r === "object" && "data" in r && r.data && typeof r.data === "object" ? r.data : r;
    const s = (x) => typeof x === "string" ? x : "";
    return {
      issueId,
      auditId,
      ruleId: typeof fix.ruleId === "string" ? fix.ruleId : null,
      status: fix.status === "fixed" ? "fixed" : "no_fix",
      source: s(fix.source) || "none",
      fixCode: s(fix.fixCode),
      fixCss: s(fix.fixCss),
      explanation: typeof fix.explanation === "string" ? fix.explanation : null,
      aiGenerated: fix.aiGenerated === true,
      noFixReason: typeof fix.noFixReason === "string" ? fix.noFixReason : null
    };
  }
};
function selectIssues(issues, opts = {}) {
  const rank = { critical: 0, serious: 1, moderate: 2, minor: 3 };
  const limit = rank[opts.minSeverity ?? "minor"] ?? 3;
  return issues.filter((i) => (i.kind === void 0 || i.kind === "violation") && (rank[i.severity] ?? 3) <= limit).sort((a, b) => (rank[a.severity] ?? 3) - (rank[b.severity] ?? 3)).slice(0, Math.max(1, Math.min(opts.max ?? 20, 50)));
}

// src/advanced/fix-pr.ts
var FIX_BRANCH_PREFIX = "accessfy/fix-";
var FIX_PR_DISABLED_TEXT = {
  fork: "Fix pull requests are off for pull requests from forks: the fork's code must not run with a token that can write to this repository.",
  "untrusted-event": "Fix pull requests are off for pull_request_target: that event runs with write access for code you have not reviewed.",
  "fix-branch": "This run is on an Accessfy fix branch, so no new fix pull request is opened.",
  "no-token": "Fix pull requests need `github-token` with `contents: write` and `pull-requests: write`.",
  "no-repo": "The repository could not be read from the environment (GITHUB_REPOSITORY).",
  "unsupported-event": "Fix pull requests run on push, pull_request and workflow_dispatch events."
};
function fixPrDisabledReason(eventName, event, env, token) {
  if (eventName === "pull_request_target") return "untrusted-event";
  if (isForkPullRequest(eventName, event)) return "fork";
  if (!["push", "pull_request", "workflow_dispatch", "schedule"].includes(eventName ?? "")) return "unsupported-event";
  const head2 = event?.pull_request?.head?.ref;
  const ref = typeof head2 === "string" ? head2 : env.GITHUB_HEAD_REF || env.GITHUB_REF_NAME || "";
  if (ref.startsWith(FIX_BRANCH_PREFIX)) return "fix-branch";
  if (!token) return "no-token";
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(env.GITHUB_REPOSITORY ?? "")) return "no-repo";
  return null;
}
function fixBase(event, env) {
  const pr = event?.pull_request;
  const branch = typeof pr?.head?.ref === "string" ? pr.head.ref : env.GITHUB_REF_NAME ?? "";
  const sha = typeof pr?.head?.sha === "string" ? pr.head.sha : env.GITHUB_SHA ?? "";
  if (!/^[A-Za-z0-9._/-]{1,200}$/.test(branch) || !/^[0-9a-f]{40}$/.test(sha)) return null;
  return { branch, sha };
}
function b64(s) {
  return Buffer.from(s, "utf8").toString("base64");
}
async function gh(ctx, f, sleep, method, path, body) {
  return call({ ...ctx, prNumber: 0 }, f, method, path, body, sleep);
}
function ghError(status, step) {
  if (status === 401) return new GithubApiError(status, `GitHub did not accept the token (${step}). Pass \`github-token: \${{ secrets.GITHUB_TOKEN }}\`.`);
  if (status === 403 || status === 404) {
    return new GithubApiError(
      status,
      `The GitHub token cannot ${step}. Add \`permissions: contents: write\` and \`pull-requests: write\` to the job, and allow GitHub Actions to create pull requests (Settings \u2192 Actions \u2192 General \u2192 Workflow permissions).`
    );
  }
  return new GithubApiError(status, `GitHub did not accept the request to ${step}. Re-run the job to try again.`);
}
async function json(res) {
  return await res.json();
}
async function runActionFixPr(input2, deps) {
  const sleep = deps.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  const f = deps.githubFetch ?? fetch;
  const base = fixBase(deps.event, deps.env);
  if (!base) throw new GithubApiError(0, "The branch and commit of this run could not be read, so no fix pull request was opened.");
  const client = new FixPanelClient({ apiUrl: deps.panel.apiUrl, apiKey: deps.panel.apiKey, fetchImpl: deps.panel.fetchImpl });
  const items = [];
  const auditIds = input2.pages.map((p) => p.auditId).filter((x) => !!x);
  let budget = input2.max;
  for (const auditId of auditIds) {
    if (budget <= 0) break;
    const issues = selectIssues(await client.listIssues(auditId), { max: budget, minSeverity: input2.minSeverity });
    for (const issue of issues) {
      try {
        items.push({ issue, fix: await client.requestFix(auditId, issue.id) });
      } catch (err) {
        if (err instanceof FixPanelError && (err.code === "plan" || err.code === "auth" || err.code === "rate_limited")) throw err;
        items.push({ issue, fix: null });
      }
      budget--;
    }
  }
  const { changed, outcomes } = await applyFixes(items, { root: deps.root, files: deps.files });
  const applied = outcomes.filter((o) => o.status === "applied").length;
  if (applied === 0) return { status: "nothing", outcomes, applied };
  const blobs = [];
  for (const [path, content] of changed) {
    const r = await gh(deps.github, f, sleep, "POST", `/repos/${deps.github.repo}/git/blobs`, { content: b64(content), encoding: "base64" });
    if (!r.ok) throw ghError(r.status, "create the fix commit");
    blobs.push({ path, sha: (await json(r)).sha });
  }
  const parent = await gh(deps.github, f, sleep, "GET", `/repos/${deps.github.repo}/git/commits/${base.sha}`);
  if (!parent.ok) throw ghError(parent.status, "read the current commit");
  const baseTree = (await json(parent)).tree?.sha;
  const tree = await gh(deps.github, f, sleep, "POST", `/repos/${deps.github.repo}/git/trees`, {
    base_tree: baseTree,
    tree: blobs.map((x) => ({ path: x.path, mode: "100644", type: "blob", sha: x.sha }))
  });
  if (!tree.ok) throw ghError(tree.status, "create the fix commit");
  const treeSha = (await json(tree)).sha;
  const commit = await gh(deps.github, f, sleep, "POST", `/repos/${deps.github.repo}/git/commits`, { message: commitMessage(outcomes), tree: treeSha, parents: [base.sha] });
  if (!commit.ok) throw ghError(commit.status, "create the fix commit");
  const commitSha = (await json(commit)).sha;
  const branch = fixBranchName((deps.now ?? (() => /* @__PURE__ */ new Date()))(), deps.env.GITHUB_RUN_ID ?? auditIds[0] ?? "run");
  const ref = await gh(deps.github, f, sleep, "POST", `/repos/${deps.github.repo}/git/refs`, { ref: `refs/heads/${branch}`, sha: commitSha });
  if (ref.status === 422) {
    const upd = await gh(deps.github, f, sleep, "PATCH", `/repos/${deps.github.repo}/git/refs/heads/${branch}`, { sha: commitSha, force: true });
    if (!upd.ok) throw ghError(upd.status, "update the fix branch");
  } else if (!ref.ok) throw ghError(ref.status, "create the fix branch");
  const title = fixPrTitle(outcomes);
  const body = fixPrBody(outcomes, { pages: input2.pages.map((p) => p.url), auditIds, dashboardUrl: input2.dashboardUrl, via: "the Accessfy GitHub Action" });
  const owner = deps.github.repo.split("/")[0];
  const list = await gh(deps.github, f, sleep, "GET", `/repos/${deps.github.repo}/pulls?head=${encodeURIComponent(`${owner}:${branch}`)}&state=open`);
  const open = list.ok ? await json(list) : [];
  let prNumber;
  let prUrl;
  let status;
  if (Array.isArray(open) && typeof open[0]?.number === "number") {
    const upd = await gh(deps.github, f, sleep, "PATCH", `/repos/${deps.github.repo}/pulls/${open[0].number}`, { title, body });
    if (!upd.ok) throw ghError(upd.status, "update the fix pull request");
    prNumber = open[0].number;
    prUrl = open[0].html_url ?? "";
    status = "updated";
  } else {
    const pr = await gh(deps.github, f, sleep, "POST", `/repos/${deps.github.repo}/pulls`, { title, head: branch, base: base.branch, body, maintainer_can_modify: false });
    if (!pr.ok) throw ghError(pr.status, "open the fix pull request");
    const pj = await json(pr);
    prNumber = pj.number;
    prUrl = pj.html_url ?? "";
    status = "opened";
  }
  const before = new Map(input2.pages.map((p) => [p.url, { score: p.score, violations: p.violations }]));
  let pages = input2.pages.map((p) => ({ url: p.url, before: before.get(p.url) ?? null, after: null }));
  let note = "Waiting for a preview deployment of this branch. Accessfy checks it again when the deployment is ready (Vercel, Netlify or any deployment that reports to GitHub) and updates this comment.";
  if (deps.recheck) {
    const after = await deps.recheck(input2.pages.map((p) => p.url));
    pages = after.map((a) => ({ ...a, before: before.get(a.url) ?? a.before }));
    note = "Checked again after the fixes.";
  }
  const comment = await upsertPrComment({ ...deps.github, prNumber }, recheckComment(pages, { applied, note }), f, sleep, FIX_RECHECK_MARKER);
  return { status, outcomes, applied, branch, prNumber, prUrl, commentUrl: comment.url };
}
async function recheckFixPr(branch, pages, deps) {
  if (!branch.startsWith(FIX_BRANCH_PREFIX)) return null;
  const sleep = deps.sleep ?? ((ms) => new Promise((r2) => setTimeout(r2, ms)));
  const f = deps.githubFetch ?? fetch;
  const owner = deps.github.repo.split("/")[0];
  const list = await gh(deps.github, f, sleep, "GET", `/repos/${deps.github.repo}/pulls?head=${encodeURIComponent(`${owner}:${branch}`)}&state=open`);
  if (!list.ok) throw ghError(list.status, "read the fix pull request");
  const open = await json(list);
  const n = Array.isArray(open) ? open[0]?.number : void 0;
  if (typeof n !== "number") return null;
  const r = await upsertPrComment({ ...deps.github, prNumber: n }, recheckComment(pages, { applied: deps.applied, note: "Checked again on the preview deployment of this branch." }), f, sleep, FIX_RECHECK_MARKER);
  return { prNumber: n, commentUrl: r.url };
}

// src/advanced/preview.ts
var PREVIEW_COMMENT_MARKER = "<!-- accessfy-preview -->";
var DASHBOARD_HOSTS = /(^|\.)(vercel\.com|app\.netlify\.com|netlify\.com|github\.com)$/i;
var MAX_PATHS = 20;
var PREVIEW_SKIP_TEXT = {
  "not-deployment-status": "This run is not a deployment_status event.",
  "not-success": "The deployment is not ready yet (state is not success), so nothing was checked. The check runs when the deployment succeeds.",
  "no-url": "The deployment did not report a page address (environment_url), so nothing was checked.",
  "bad-url": "The deployment address is not a valid https address, so nothing was checked.",
  "dashboard-url": "The deployment reported a dashboard or log address instead of the site, so nothing was checked.",
  "no-sha": "The deployment did not report a commit, so its pull request could not be found."
};
function rec2(v) {
  return v && typeof v === "object" && !Array.isArray(v) ? v : null;
}
function previewFromEvent(eventName, event) {
  if (eventName !== "deployment_status") return { ok: false, reason: "not-deployment-status" };
  const e = rec2(event);
  const status = rec2(e?.deployment_status);
  const deployment = rec2(e?.deployment);
  if (!status || status.state !== "success") return { ok: false, reason: "not-success" };
  const raw = [status.environment_url, status.target_url].find((x) => typeof x === "string" && x.trim() !== "");
  if (!raw) return { ok: false, reason: "no-url" };
  let u;
  try {
    u = new URL(raw.trim());
  } catch {
    return { ok: false, reason: "bad-url" };
  }
  if (u.protocol !== "https:" || u.username || u.password) return { ok: false, reason: "bad-url" };
  if (DASHBOARD_HOSTS.test(u.hostname)) return { ok: false, reason: "dashboard-url" };
  const sha = typeof deployment?.sha === "string" && /^[0-9a-f]{40}$/.test(deployment.sha) ? deployment.sha : "";
  if (!sha) return { ok: false, reason: "no-sha" };
  const creator = String(rec2(status.creator)?.login ?? rec2(deployment?.creator)?.login ?? "").toLowerCase();
  const provider = /vercel/.test(creator) || /\.vercel\.app$/i.test(u.hostname) ? "vercel" : /netlify/.test(creator) || /\.netlify\.app$/i.test(u.hostname) ? "netlify" : "other";
  const environment = typeof deployment?.environment === "string" ? deployment.environment.slice(0, 100) : "";
  return { ok: true, target: { url: `${u.origin}${u.pathname === "/" ? "" : u.pathname.replace(/\/+$/, "")}`, sha, environment, provider } };
}
function previewUrls(base, pathsInput) {
  const origin = new URL(base).origin;
  const basePath = new URL(base).pathname.replace(/\/+$/, "");
  const parts = pathsInput.split(/\r?\n|,\s+/).map((s) => s.trim()).filter((s) => s && !s.startsWith("#"));
  if (parts.length === 0) return { urls: [`${origin}${basePath || "/"}`], ignored: [] };
  const urls = [];
  const ignored = [];
  for (const p of parts) {
    if (!/^\/(?!\/)[^\s\\]*$/.test(p)) {
      ignored.push(p);
      continue;
    }
    const full = new URL(`${basePath}${p}`, origin).href;
    if (new URL(full).origin !== origin) {
      ignored.push(p);
      continue;
    }
    if (!urls.includes(full)) urls.push(full);
    if (urls.length >= MAX_PATHS) break;
  }
  return { urls, ignored };
}
async function findPullRequestForCommit(ctx, sha, fetchImpl = fetch, sleep = (ms) => new Promise((r) => setTimeout(r, ms))) {
  const res = await call({ ...ctx, prNumber: 0 }, fetchImpl, "GET", `/repos/${ctx.repo}/commits/${sha}/pulls?per_page=10`, void 0, sleep);
  if (!res.ok) return null;
  const list = await res.json();
  const pr = Array.isArray(list) ? list.find((p) => p.state === "open" && typeof p.number === "number") : void 0;
  if (!pr) return null;
  return { number: pr.number, headRef: typeof pr.head?.ref === "string" ? pr.head.ref : "" };
}
function fmt(v) {
  return typeof v === "number" && Number.isFinite(v) ? (Math.round(v * 10) / 10).toString() : "\u2014";
}
function previewComment(target, pages, opts) {
  const sorted = [...pages].sort((a, b) => (a.score ?? -1) - (b.score ?? -1));
  const passed = pages.length > 0 && pages.every((p) => p.ok && p.passed);
  const provider = target.provider === "vercel" ? "Vercel" : target.provider === "netlify" ? "Netlify" : "the preview";
  const lines = [
    logoMarkdown(),
    "",
    `### Accessibility check of ${provider} deployment: ${passed ? "passed" : "failed"}`,
    "",
    `Checked ${pages.length} page${pages.length === 1 ? "" : "s"} on \`${cell2(target.url, 120)}\`${target.environment ? ` (${cell2(target.environment, 60)})` : ""} at WCAG 2.2 AAA; the gate uses level ${cell2(opts.level, 4)} and a passing score of ${opts.threshold}.`,
    "",
    "| Page | Score | Violations | Critical | Gate |",
    "|---|---:|---:|---:|---|"
  ];
  for (const p of sorted) {
    const path = (() => {
      try {
        const u = new URL(p.url);
        return `${u.pathname}${u.search}` || "/";
      } catch {
        return p.url;
      }
    })();
    if (!p.ok) {
      lines.push(`| \`${cell2(path, 80)}\` | \u2014 | \u2014 | \u2014 | Not checked: ${cell2(p.error ?? "error", 100)} |`);
      continue;
    }
    lines.push(`| \`${cell2(path, 80)}\` | ${fmt(p.score)} | ${p.violations} | ${p.critical} | ${p.passed ? "Passed" : "Failed"} |`);
  }
  lines.push(
    "",
    "Scores and counts are the same as in the Accessfy Chrome extension. Automated checks find only part of WCAG problems; keyboard and screen reader checks still need a person."
  );
  if (opts.jobUrl) lines.push("", `[Full report in the job summary](${opts.jobUrl})`);
  return lines.join("\n");
}
async function upsertPreviewComment(ctx, body, fetchImpl = fetch, sleep = (ms) => new Promise((r) => setTimeout(r, ms))) {
  return upsertPrComment(ctx, body, fetchImpl, sleep, PREVIEW_COMMENT_MARKER);
}

// ../mcp-server/src/engine-client.ts
import { randomUUID } from "node:crypto";

// ../mcp-server/src/url-guard.ts
var LOCAL_HOSTNAMES = /* @__PURE__ */ new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);
function isLocalHostname2(hostname) {
  return LOCAL_HOSTNAMES.has(hostname.trim().toLowerCase());
}
function assertSecureUrl2(raw, label) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(tr2({ en: `${label} is not a valid address: ${raw}`, tr: `${label} ge\xE7erli bir adres de\u011Fil: ${raw}`, nl: `${label} is geen geldig adres: ${raw}` }));
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error(tr2({ en: `${label}: only https:// is supported (http:// on a local address).`, tr: `${label}: yaln\u0131zca https:// (yerel adreste http://) desteklenir.`, nl: `${label}: alleen https:// wordt ondersteund (http:// bij een lokaal adres).` }));
  }
  if (u.username || u.password) throw new Error(tr2({ en: `${label}: the address must not contain a user name or password.`, tr: `${label}: adreste kullan\u0131c\u0131 ad\u0131/parola olamaz.`, nl: `${label}: het adres mag geen gebruikersnaam of wachtwoord bevatten.` }));
  if (u.protocol === "http:" && !isLocalHostname2(u.hostname)) {
    throw new Error(
      tr2({
        en: `${label}: use https:// for addresses that are not local (the API key is never sent as plain text). Local addresses: localhost, 127.0.0.1, [::1].`,
        tr: `${label}: yerel olmayan adreslerde https:// zorunludur (API anahtar\u0131 a\xE7\u0131k metin g\xF6nderilmez). Yerel adres: localhost, 127.0.0.1, [::1].`,
        nl: `${label}: gebruik https:// voor adressen die niet lokaal zijn (de API-sleutel wordt nooit als platte tekst verzonden). Lokale adressen: localhost, 127.0.0.1, [::1].`
      })
    );
  }
  return raw.replace(/\/+$/, "");
}

// ../mcp-server/src/engine-client.ts
var DEFAULT_PANEL_URL2 = "https://app.accessfy.ai";
var DEFAULT_TIMEOUT_MS = 12e4;
var MAX_RATE_LIMIT_RETRIES2 = 2;
var MAX_RETRY_WAIT_MS3 = 61e3;
var HEALTH_TIMEOUT_MS = 5e3;
var DOC_CALL_TIMEOUT_MS = 3e5;
var BRIDGE_BATCH_MAX_EVENTS = 25;
var BRIDGE_BATCH_MAX_BYTES = 36e3;
var BRIDGE_RETRY_MAX_WAIT_MS2 = 61e3;
var BRIDGE_CRITICAL_RETRIES = 2;
var BRIDGE_NORMAL_RETRIES = 1;
var BRIDGE_CRITICAL_EVENT_TYPES = /* @__PURE__ */ new Set(["scan_completed", "error"]);
var PANEL_MAX_BODY_BYTES = 1e6;
var PANEL_MAX_DOC_BODY_BYTES = Math.ceil(50 * 1024 * 1024 * 4 / 3) + 8 + 256 * 1024;
var PANEL_TOOL_HEADER = "x-accessfy-tool";
var DOC_TOOL_NAME = /^(?:accessfy_)?(remediate_document|convert_pdf_form)$/i;
function parseRetryAfterMs(v) {
  if (v === null || v === void 0 || v.trim() === "") return null;
  const secs = Number(v);
  if (Number.isFinite(secs)) return secs >= 0 ? secs * 1e3 : null;
  const at = Date.parse(v);
  return Number.isFinite(at) ? Math.max(at - Date.now(), 0) : null;
}
function safeRetryAfter(v) {
  return v !== null && /^\d{1,6}$/.test(v.trim()) ? v.trim() : null;
}
function redactedMark() {
  return tr2({ en: "[REDACTED]", tr: "[G\u0130ZL\u0130]", nl: "[VERBORGEN]" });
}
function maskSecrets(text, key = process.env.ACCESSFY_API_KEY) {
  const mark = redactedMark();
  let out = text.replace(/afy_[A-Za-z0-9_]{8,}/g, `afy_${mark}`);
  const k = key?.trim();
  if (k && k.length >= 8) out = out.split(k).join(mark);
  return out;
}
function readableCodeMessage(code) {
  switch (code) {
    case "input_rejected":
      return tr2({ en: "The input was rejected. Check the arguments (address, HTML or file) and try again.", tr: "Girdi reddedildi. Arg\xFCmanlar\u0131 (adres, HTML ya da dosya) denetleyip yeniden deneyin.", nl: "De invoer is geweigerd. Controleer de argumenten (adres, HTML of bestand) en probeer het opnieuw." });
    case "input_too_long":
    case "input_too_large":
      return tr2({ en: "The input is too long. Shorten it (for example a smaller HTML fragment) and try again.", tr: "Girdi \xE7ok uzun. K\u0131salt\u0131p (\xF6r. daha k\xFC\xE7\xFCk bir HTML par\xE7as\u0131) yeniden deneyin.", nl: "De invoer is te lang. Maak deze korter (bijvoorbeeld een kleiner HTML-fragment) en probeer het opnieuw." });
    case "input_blocked":
      return tr2({ en: "The input was blocked by a safety rule. Remove instructions or unusual content from it and try again.", tr: "Girdi bir g\xFCvenlik kural\u0131na tak\u0131ld\u0131. \u0130\xE7indeki talimatlar\u0131 ya da ola\u011Fan d\u0131\u015F\u0131 i\xE7eri\u011Fi \xE7\u0131kar\u0131p yeniden deneyin.", nl: "De invoer is geblokkeerd door een veiligheidsregel. Verwijder instructies of ongebruikelijke inhoud en probeer het opnieuw." });
    case "audit_not_found":
      return tr2({ en: "The saved audit was not found (it may have been deleted or belong to another account). Run the audit again.", tr: "Kay\u0131tl\u0131 denetim bulunamad\u0131 (silinmi\u015F ya da ba\u015Fka bir hesaba ait olabilir). Denetimi yeniden \xE7al\u0131\u015Ft\u0131r\u0131n.", nl: "De opgeslagen audit is niet gevonden (deze is mogelijk verwijderd of hoort bij een ander account). Voer de audit opnieuw uit." });
    case "export_failed":
      return tr2({ en: "accessfy.ai could not build the report file. Try again in a few minutes.", tr: "accessfy.ai rapor dosyas\u0131n\u0131 olu\u015Fturamad\u0131. Birka\xE7 dakika sonra yeniden deneyin.", nl: "accessfy.ai kon het rapportbestand niet maken. Probeer het over een paar minuten opnieuw." });
    case "ai_unavailable":
      return tr2({ en: "The AI service is not available right now. Try again in a few minutes.", tr: "Yapay zek\xE2 hizmeti \u015Fu an kullan\u0131lam\u0131yor. Birka\xE7 dakika sonra yeniden deneyin.", nl: "De AI-dienst is op dit moment niet beschikbaar. Probeer het over een paar minuten opnieuw." });
    default:
      return null;
  }
}
function safeCode(code) {
  return /^[a-z0-9_.-]{1,64}$/i.test(code) ? code : "";
}
function readableErrorCode(parsed, text) {
  const code = parsed && typeof parsed === "object" ? parsed.error : void 0;
  if (typeof code === "string" && code !== "") return readableCodeMessage(code) ?? safeCode(code);
  return text.trim() === "" ? "" : tr2({ en: "(the response was not JSON)", tr: "(yan\u0131t JSON de\u011Fil)", nl: "(het antwoord was geen JSON)" });
}
var CI_RUN_ID_RE = /^[A-Za-z0-9._:-]{1,64}$/;
var EngineError = class extends Error {
  constructor(message, status, code = "failed") {
    super(maskSecrets(message));
    this.status = status;
    this.code = code;
    this.name = "EngineError";
  }
};
function waitSentence(ra) {
  if (!ra) return tr2({ en: " Try again in a minute.", tr: " Bir dakika sonra yeniden deneyin.", nl: " Probeer het over een minuut opnieuw." });
  const one = Number(ra) === 1;
  return tr2({ en: ` Wait ${ra} ${one ? "second" : "seconds"} and try again.`, tr: ` ${ra} saniye bekleyip yeniden deneyin.`, nl: ` Wacht ${ra} ${one ? "seconde" : "seconden"} en probeer het opnieuw.` });
}
function isUnexpandedPlaceholder(v) {
  return /^\$\{[^}]*\}$/.test(v) || /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(v) || /^%[A-Za-z_][A-Za-z0-9_]*%$/.test(v);
}
function envOrUndefined(v) {
  const t = v?.trim();
  return t && !isUnexpandedPlaceholder(t) ? t : void 0;
}
var EngineClient = class _EngineClient {
  baseUrl;
  panelUrl;
  /** Yerel/özel motor adresi AÇIKÇA verildi mi (seçenek ya da ACCESSFY_API_URL)? Verilmediyse CI denetimi panele gider. */
  engineExplicit;
  sleepImpl;
  apiKey;
  timeoutMs;
  fetchImpl;
  healthy = null;
  healthTimer = null;
  constructor(opts = {}) {
    this.panelUrl = assertSecureUrl2(opts.panelUrl ?? envOrUndefined(process.env.ACCESSFY_PANEL_URL) ?? DEFAULT_PANEL_URL2, "ACCESSFY_PANEL_URL");
    this.baseUrl = assertSecureUrl2(opts.baseUrl ?? envOrUndefined(process.env.ACCESSFY_API_URL) ?? this.panelUrl, "--api-url / ACCESSFY_API_URL");
    this.engineExplicit = Boolean(opts.baseUrl ?? envOrUndefined(process.env.ACCESSFY_API_URL));
    this.sleepImpl = opts.sleepImpl ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.apiKey = envOrUndefined(opts.apiKey ?? process.env.ACCESSFY_API_KEY);
    this.timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = opts.fetchImpl ?? fetch;
  }
  /** Sağlık denetiminin ve günlüklerin gösterdiği hedef: panel (varsayılan) ya da açıkça verilen yerel motor. */
  get healthTarget() {
    return this.engineExplicit ? this.baseUrl : this.panelUrl;
  }
  /** Son bilinen sağlık durumu (null = henüz ölçülmedi). */
  get isHealthy() {
    return this.healthy;
  }
  // ─────────────────────────── sağlık ───────────────────────────
  /**
   * Sağlık: varsayılan kurulumda bağımlılık PANELdir (herkese açık canlılık ucu); yerel motor yalnız
   * geliştirici kipinde (`--api-url` / ACCESSFY_API_URL) sorgulanır. Eskiden her zaman yerel bir adres sorgulanırdı:
   * motoru olmayan kullanıcıda `/healthz` hep 503 verir, günlükte yanlış "motor erişilemiyor" uyarısı çıkardı.
   */
  async checkHealth() {
    try {
      const res = this.engineExplicit ? await this.raw("GET", "/api/v1/health", void 0, HEALTH_TIMEOUT_MS, {}, this.baseUrl, false) : await this.raw("GET", "/api/health/live", void 0, HEALTH_TIMEOUT_MS, {}, this.panelUrl, false);
      this.healthy = res.ok;
    } catch {
      this.healthy = false;
    }
    return this.healthy;
  }
  /**
   * Periyodik sağlık izleme — sağlıklıyken 60 s, düşükken üstel geri çekilme
   * (5 s → 10 s → ... → 60 s). `unref` sayesinde süreci ayakta tutmaz.
   */
  startHealthMonitor(onChange) {
    let delay = 5e3;
    const tick = async () => {
      const before = this.healthy;
      const now = await this.checkHealth();
      if (before !== now) onChange?.(now);
      delay = now ? 6e4 : Math.min(delay * 2, 6e4);
      this.healthTimer = setTimeout(() => void tick(), delay);
      this.healthTimer.unref();
    };
    void tick();
  }
  stopHealthMonitor() {
    if (this.healthTimer) clearTimeout(this.healthTimer);
    this.healthTimer = null;
  }
  // ─────────────────────────── MCP ───────────────────────────
  async listTools() {
    const data = await this.panel("GET", "/api/mcp/tools", void 0, 15e3, { maxRetries: 1 });
    return data.tools ?? [];
  }
  /** `signal`: MCP istemcisi isteği iptal ederse (notifications/cancelled) panel isteği de kesilir. */
  async callTool(name, args, signal) {
    const payload = { name, arguments: args };
    const isDoc = DOC_TOOL_NAME.test(name.trim());
    const limit = isDoc ? PANEL_MAX_DOC_BODY_BYTES : PANEL_MAX_BODY_BYTES;
    const bytes = Buffer.byteLength(JSON.stringify(payload), "utf8");
    if (bytes > limit) {
      throw new EngineError(
        isDoc ? tr2(
          { en: `The document is too large to send (${(bytes / 1e6).toFixed(2)} MB request; the limit is a 50 MB file). Split or compress the document and try again.`, tr: `Belge g\xF6nderilemeyecek kadar b\xFCy\xFCk (istek ${(bytes / 1e6).toFixed(2)} MB; s\u0131n\u0131r 50 MB dosya). Belgeyi b\xF6l\xFCp ya da k\xFC\xE7\xFClt\xFCp yeniden deneyin.`, nl: `Het document is te groot om te verzenden (aanvraag van ${(bytes / 1e6).toFixed(2)} MB; de limiet is een bestand van 50 MB). Splits of comprimeer het document en probeer het opnieuw.` }
        ) : tr2(
          { en: `The request is too large (${(bytes / 1e6).toFixed(2)} MB; the limit is ${PANEL_MAX_BODY_BYTES / 1e6} MB). Send a smaller input.`, tr: `\u0130stek \xE7ok b\xFCy\xFCk (${(bytes / 1e6).toFixed(2)} MB; s\u0131n\u0131r ${PANEL_MAX_BODY_BYTES / 1e6} MB). Daha k\xFC\xE7\xFCk bir girdi g\xF6nderin.`, nl: `De aanvraag is te groot (${(bytes / 1e6).toFixed(2)} MB; de limiet is ${PANEL_MAX_BODY_BYTES / 1e6} MB). Stuur kleinere invoer.` }
        ),
        413,
        "too_large"
      );
    }
    const headers = isDoc ? { [PANEL_TOOL_HEADER]: name.trim() } : void 0;
    return this.panel("POST", "/api/mcp/call", payload, isDoc ? DOC_CALL_TIMEOUT_MS : void 0, { signal, headers, docTool: isDoc });
  }
  /** Anahtar tanımlı mı (değeri dışarı verilmez). */
  get hasApiKey() {
    return Boolean(this.apiKey);
  }
  /**
   * Motorun PDF/Excel raporu (panelle aynı dosya; BAGLAMA_PLANI 0, Kule kararı a): `POST /api/audits/export/report`, ortak rapor
   * çekirdeğinin istemcisiyle. Anahtar bu sınıfın dışına çıkmaz; hata `EngineError` (ileti dili + makine kodu, HTTP kodu iletide yok).
   */
  async fetchReport(auditId, format, language) {
    if (!this.apiKey) throw this.panelErrorOf(401, { code: "api_key_missing" }, null);
    const res = await fetchServerReport({
      apiKey: this.apiKey,
      auditId,
      format,
      language,
      baseUrl: this.panelUrl,
      fetch: this.fetchImpl,
      signal: AbortSignal.timeout(DOC_CALL_TIMEOUT_MS)
    });
    if (res.ok) return { bytes: res.bytes, mime: res.mime, mode: res.mode };
    if (res.status === 0) {
      throw new EngineError(
        res.code === "aborted" ? tr2({ en: "accessfy.ai did not send the report in time. Try again; large reports can take up to two minutes.", tr: "accessfy.ai raporu zaman\u0131nda g\xF6ndermedi. Yeniden deneyin; b\xFCy\xFCk raporlar iki dakikaya kadar s\xFCrebilir.", nl: "accessfy.ai heeft het rapport niet op tijd verzonden. Probeer het opnieuw; grote rapporten kunnen tot twee minuten duren." }) : tr2({ en: `Could not reach accessfy.ai (${this.panelUrl}) to get the report. Check your internet connection and try again.`, tr: `Rapor i\xE7in accessfy.ai'ye (${this.panelUrl}) ula\u015F\u0131lamad\u0131. \u0130nternet ba\u011Flant\u0131n\u0131z\u0131 denetleyip yeniden deneyin.`, nl: `accessfy.ai (${this.panelUrl}) kon niet worden bereikt om het rapport op te halen. Controleer uw internetverbinding en probeer het opnieuw.` }),
        null,
        res.code === "aborted" ? "aborted" : "network"
      );
    }
    throw this.panelErrorOf(res.status, { code: res.code }, res.retryAfter === null ? null : String(res.retryAfter));
  }
  panelErrorOf(status, parsed, retryAfter) {
    if (status === 401 && parsed.code === "api_key_missing") {
      return new EngineError(
        tr2(
          { en: "No API key is set. Create a key with the `mcp` scope in the accessfy.ai panel (Settings \u2192 API keys) and set it as the ACCESSFY_API_KEY environment variable.", tr: "API anahtar\u0131 tan\u0131ml\u0131 de\u011Fil. accessfy.ai panelinde (Ayarlar \u2192 API anahtarlar\u0131) `mcp` kapsaml\u0131 bir anahtar olu\u015Fturun ve ACCESSFY_API_KEY ortam de\u011Fi\u015Fkeni olarak verin.", nl: "Er is geen API-sleutel ingesteld. Maak in het accessfy.ai-dashboard (Instellingen \u2192 API-sleutels) een sleutel met de scope `mcp` en stel deze in als de omgevingsvariabele ACCESSFY_API_KEY." }
        ),
        null,
        "api_key_missing"
      );
    }
    const e = this.panelError(status, parsed, retryAfter, "mcp");
    return new EngineError(e.message, status, e.code);
  }
  // ─────────────────────────── CI ───────────────────────────
  /**
   * CI denetimi. Varsayılan yol PANELİN `/api/audit/ci` ucudur (`audit:ci` kapsamlı API anahtarı gerekir;
   * motor kodu pakette yoktur). Motor adresi AÇIKÇA verildiyse (`--api-url` / ACCESSFY_API_URL; geliştirici kipi)
   * eski yol kullanılır: doğrudan `<motor>/api/v1/ci/scan`.
   */
  async ciScan(url, opts = {}) {
    const body = {
      url,
      level: opts.level ?? "AA",
      threshold_score: opts.threshold_score ?? 80,
      fail_on_critical: opts.fail_on_critical ?? true,
      include_sarif: opts.include_sarif ?? false
    };
    if (!this.engineExplicit) return this.ciScanViaPanel(body, opts.runId);
    return this.json(
      "POST",
      "/api/v1/ci/scan",
      body,
      void 0,
      // ci/scan hata durumunda da success:false + exit_code:1 döner → zarfı kabul et
      true
    );
  }
  /** Panel CI ucu: yanıt motor zarfıdır (`{success, data}`); başarısız tarama da `exit_code:1` ile gelir ve kabul edilir. */
  async ciScanViaPanel(body, runId) {
    const headers = { "Idempotency-Key": randomUUID() };
    if (runId !== void 0 && CI_RUN_ID_RE.test(runId)) headers["X-CI-Run-Id"] = runId;
    return this.panel("POST", "/api/audit/ci", body, void 0, {
      scope: "audit:ci",
      acceptUnsuccessfulEnvelope: true,
      headers
    });
  }
  // ─────────────────────────── köprü (best-effort) ───────────────────────────
  // Oturumlar PANELE (organizasyona bağlı) açılır; `Authorization: Bearer afy_live_…` ile (kapsam `mcp` ya da
  // `audit:ci`). API anahtarı yoksa istek ATILMAZ. Yayın/kapatma ayrıca oturuma özel `X-Bridge-Token` ister.
  async createBridgeSession(req) {
    if (!this.apiKey) return null;
    try {
      const res = await this.raw("POST", "/api/bridge/sessions", req, 1e4, {}, this.panelUrl);
      if (!res.ok) return null;
      const env = await res.json();
      const s = env?.data;
      return s && typeof s.session_id === "string" && typeof s.publish_token === "string" ? s : null;
    } catch {
      return null;
    }
  }
  /** Tek olay (geriye dönük uyum). Bitiş/hata olayları Retry-After'a uyarak yeniden denenir. */
  async sendBridgeEvent(session, event) {
    return this.bridgePost(session, "events", event, BRIDGE_CRITICAL_EVENT_TYPES.has(event.type) ? BRIDGE_CRITICAL_RETRIES : BRIDGE_NORMAL_RETRIES);
  }
  /**
   * Toplu gönderim (O1): olaylar 25'lik (ve ≤36 KB) parçalarla `{events:[…]}` gövdesiyle gider. 200 ihlalli bir tarama
   * eskiden ~205 istekle anahtar başına 60 istek/dk sınırını aşıyordu; artık ~8 istek. Eski panel dizi biçimini bilmez
   * (400, `accepted` yok → 0) → kalan olaylar tek tek gönderilir. Panel toplu gövdede ilk geçersiz olayda 400 + `accepted:N`
   * döner ve ilk N olay ZATEN yayınlanmıştır: yalnız `chunk.slice(N)` yeniden gönderilir (yinelenen olay / boşa oturum hakkı yok).
   * Tümü kabul edildiyse true.
   */
  async sendBridgeEvents(session, events) {
    let allOk = true;
    for (const chunk of _EngineClient.chunkBridgeEvents(events)) {
      const { status, accepted } = await this.bridgePostDetail(session, "events", { events: chunk }, BRIDGE_NORMAL_RETRIES);
      if (status !== null && status >= 200 && status < 300) continue;
      if (status === 400) {
        for (const ev of chunk.slice(accepted)) {
          if (!await this.sendBridgeEvent(session, ev)) allOk = false;
        }
        continue;
      }
      allOk = false;
    }
    return allOk;
  }
  /** 400 gövdesindeki `accepted` (negatif/sayı değil → 0). */
  static async readAccepted(res) {
    try {
      const j = await res.json();
      return typeof j.accepted === "number" && Number.isInteger(j.accepted) && j.accepted > 0 ? j.accepted : 0;
    } catch {
      return 0;
    }
  }
  static chunkBridgeEvents(events) {
    const chunks = [];
    let cur = [];
    let bytes = 0;
    for (const ev of events) {
      const size = Buffer.byteLength(JSON.stringify(ev), "utf8") + 1;
      if (cur.length > 0 && (cur.length >= BRIDGE_BATCH_MAX_EVENTS || bytes + size > BRIDGE_BATCH_MAX_BYTES)) {
        chunks.push(cur);
        cur = [];
        bytes = 0;
      }
      cur.push(ev);
      bytes += size;
    }
    if (cur.length) chunks.push(cur);
    return chunks;
  }
  async closeBridgeSession(session) {
    await this.bridgePost(session, "close", {}, BRIDGE_CRITICAL_RETRIES);
  }
  async bridgePost(session, leaf, body, retries) {
    const status = await this.bridgePostStatus(session, leaf, body, retries);
    return status !== null && status >= 200 && status < 300;
  }
  /** Köprü POST'u: anahtar yoksa istek atılmaz; 429 + Retry-After'da bekleyip yeniden dener; asla fırlatmaz. Durum kodu (ağ hatası: null). */
  async bridgePostStatus(session, leaf, body, retries) {
    return (await this.bridgePostDetail(session, leaf, body, retries)).status;
  }
  /** bridgePostStatus + 400 gövdesindeki `accepted` (toplu gönderimde önceden yayınlanan olay sayısı; okunamazsa 0). */
  async bridgePostDetail(session, leaf, body, retries) {
    if (!this.apiKey) return { status: null, accepted: 0 };
    const path = `/api/bridge/sessions/${encodeURIComponent(session.session_id)}/${leaf}`;
    for (let attempt = 0; ; attempt++) {
      let res;
      try {
        res = await this.raw("POST", path, body, 1e4, { "X-Bridge-Token": session.publish_token }, this.panelUrl);
      } catch {
        return { status: null, accepted: 0 };
      }
      if (res.status === 400) return { status: 400, accepted: await _EngineClient.readAccepted(res) };
      if (res.status !== 429 || attempt >= retries) return { status: res.status, accepted: 0 };
      const waitMs2 = parseRetryAfterMs(res.headers.get("Retry-After"));
      if (waitMs2 === null) return { status: res.status, accepted: 0 };
      await this.sleepImpl(Math.min(waitMs2, BRIDGE_RETRY_MAX_WAIT_MS2));
    }
  }
  // ─────────────────────────── panel (API anahtarlı) ───────────────────────────
  /**
   * Panel uçlarına `Authorization: Bearer afy_live_…` ile gider. Anahtar yoksa istek
   * ATILMADAN açık hata fırlatır. 429'da `Retry-After`'a uyarak sınırlı yeniden dener.
   */
  async panel(method, path, body, timeoutMs, popts = {}) {
    const scope = popts.scope ?? "mcp";
    if (!this.apiKey) {
      throw new EngineError(
        tr2(
          { en: `No API key is set. Create a key with the \`${scope}\` scope in the accessfy.ai panel (Settings \u2192 API keys) and set it as the ACCESSFY_API_KEY environment variable.`, tr: `API anahtar\u0131 tan\u0131ml\u0131 de\u011Fil. accessfy.ai panelinde (Ayarlar \u2192 API anahtarlar\u0131) \`${scope}\` kapsaml\u0131 bir anahtar olu\u015Fturun ve ACCESSFY_API_KEY ortam de\u011Fi\u015Fkeni olarak verin.`, nl: `Er is geen API-sleutel ingesteld. Maak in het accessfy.ai-dashboard (Instellingen \u2192 API-sleutels) een sleutel met de scope \`${scope}\` en stel deze in als de omgevingsvariabele ACCESSFY_API_KEY.` }
        ),
        null,
        "api_key_missing"
      );
    }
    for (let attempt = 0; ; attempt++) {
      let res;
      try {
        res = await this.raw(method, path, body, timeoutMs, popts.headers ?? {}, this.panelUrl, true, popts.signal);
      } catch (err) {
        if (popts.signal?.aborted) throw abortedError();
        const timedOut = err instanceof Error && err.name === "AbortError";
        throw new EngineError(
          timedOut ? tr2(
            { en: `accessfy.ai (${this.panelUrl}) did not answer in time. Check your connection and try again; large pages can take up to two minutes.`, tr: `accessfy.ai (${this.panelUrl}) zaman\u0131nda yan\u0131t vermedi. Ba\u011Flant\u0131n\u0131z\u0131 denetleyip yeniden deneyin; b\xFCy\xFCk sayfalar iki dakikaya kadar s\xFCrebilir.`, nl: `accessfy.ai (${this.panelUrl}) heeft niet op tijd geantwoord. Controleer uw verbinding en probeer het opnieuw; grote pagina's kunnen tot twee minuten duren.` }
          ) : tr2(
            { en: `Could not reach accessfy.ai (${this.panelUrl}). Check your internet connection and the ACCESSFY_PANEL_URL setting (default https://app.accessfy.ai), then try again.`, tr: `accessfy.ai'ye (${this.panelUrl}) ula\u015F\u0131lamad\u0131. \u0130nternet ba\u011Flant\u0131n\u0131z\u0131 ve ACCESSFY_PANEL_URL ayar\u0131n\u0131 (varsay\u0131lan https://app.accessfy.ai) denetleyip yeniden deneyin.`, nl: `accessfy.ai (${this.panelUrl}) kon niet worden bereikt. Controleer uw internetverbinding en de instelling ACCESSFY_PANEL_URL (standaard https://app.accessfy.ai) en probeer het daarna opnieuw.` }
          ),
          null,
          "network"
        );
      }
      const text = await this.bodyText(res);
      let parsed;
      try {
        parsed = text ? JSON.parse(text) : void 0;
      } catch {
      }
      const code = parsed?.error;
      const retryable = res.status === 429 ? code !== "quota_exceeded" : res.status === 503 ? code !== "module_unavailable" : false;
      if (retryable && attempt < (popts.maxRetries ?? MAX_RATE_LIMIT_RETRIES2)) {
        const askedMs = parseRetryAfterMs(res.headers.get("Retry-After"));
        if (askedMs === null || askedMs <= MAX_RETRY_WAIT_MS3) {
          if (popts.signal?.aborted) throw abortedError();
          await this.sleepImpl(askedMs ?? 1e3 * (attempt + 1));
          if (popts.signal?.aborted) throw abortedError();
          continue;
        }
      }
      if (!res.ok) {
        const e = this.panelError(res.status, parsed, res.headers.get("Retry-After"), scope, popts.docTool === true);
        throw new EngineError(e.message, res.status, e.code);
      }
      const env = parsed;
      if (!env || typeof env !== "object") throw invalidResponseError(res.status);
      if (env.success === false && !(popts.acceptUnsuccessfulEnvelope && env.data)) throw failedError(env.error, res.status);
      if (env.success === true && (env.data === void 0 || env.data === null) && Object.keys(env).every((k) => k === "success" || k === "meta" || k === "data")) {
        throw new EngineError(
          tr2({ en: "accessfy.ai returned an empty result, so the outcome is unknown (this is not a pass). Try again.", tr: "accessfy.ai bo\u015F sonu\xE7 d\xF6nd\xFC; sonu\xE7 belirsiz (ge\xE7ti say\u0131lmaz). Yeniden deneyin.", nl: "accessfy.ai gaf een leeg resultaat terug, dus de uitkomst is onbekend (dit telt niet als geslaagd). Probeer het opnieuw." }),
          res.status,
          "invalid_response"
        );
      }
      return env.data ?? env;
    }
  }
  /** Panel hata yanıtı → "ne oldu + ne yapmalı" iletisi + makine kodu (HTTP durum kodu iletiye yazılmaz; C3 11.12). */
  panelError(status, parsed, retryAfter, scope = "mcp", docTool = false) {
    const obj = parsed && typeof parsed === "object" ? parsed : {};
    const errorText = typeof obj.error === "string" ? obj.error : "";
    const rawCode = typeof obj.code === "string" && obj.code !== "" ? obj.code : errorText;
    const has = (c) => rawCode === c || rawCode.includes(c);
    switch (status) {
      case 401:
        return rawCode === "api_key_expired" || /expired/i.test(errorText) ? {
          code: "api_key_expired",
          message: tr2(
            { en: "Your API key has expired (keys are valid for one year). Create a new key in the accessfy.ai panel (Settings \u2192 API keys) and update ACCESSFY_API_KEY.", tr: "API anahtar\u0131n\u0131z\u0131n s\xFCresi dolmu\u015F (anahtarlar bir y\u0131l ge\xE7erlidir). accessfy.ai panelinde (Ayarlar \u2192 API anahtarlar\u0131) yeni anahtar olu\u015Fturup ACCESSFY_API_KEY de\u011Ferini g\xFCncelleyin.", nl: "Uw API-sleutel is verlopen (sleutels zijn \xE9\xE9n jaar geldig). Maak een nieuwe sleutel in het accessfy.ai-dashboard (Instellingen \u2192 API-sleutels) en werk ACCESSFY_API_KEY bij." }
          )
        } : {
          code: "api_key_invalid",
          message: tr2(
            { en: "Your API key is not valid: it may be mistyped, revoked or expired. Create a new key in the accessfy.ai panel (Settings \u2192 API keys) and update ACCESSFY_API_KEY.", tr: "API anahtar\u0131n\u0131z ge\xE7erli de\u011Fil: yanl\u0131\u015F yaz\u0131lm\u0131\u015F, iptal edilmi\u015F ya da s\xFCresi dolmu\u015F olabilir. accessfy.ai panelinde (Ayarlar \u2192 API anahtarlar\u0131) yeni anahtar olu\u015Fturup ACCESSFY_API_KEY de\u011Ferini g\xFCncelleyin.", nl: "Uw API-sleutel is niet geldig: deze is mogelijk verkeerd getypt, ingetrokken of verlopen. Maak een nieuwe sleutel in het accessfy.ai-dashboard (Instellingen \u2192 API-sleutels) en werk ACCESSFY_API_KEY bij." }
          )
        };
      case 403:
        if (has("account_read_only")) {
          return {
            code: "account_read_only",
            message: tr2(
              { en: "Your account is paused and read-only, so new scans are switched off. Complete the payment in the accessfy.ai panel (Billing) to continue.", tr: "Hesab\u0131n\u0131z ask\u0131da ve salt okunur; yeni taramalar kapal\u0131. Devam etmek i\xE7in accessfy.ai panelinde (Faturalama) \xF6demeyi tamamlay\u0131n.", nl: "Uw account is gepauzeerd en alleen-lezen, dus nieuwe scans zijn uitgeschakeld. Rond de betaling af in het accessfy.ai-dashboard (Facturering) om door te gaan." }
            )
          };
        }
        if (rawCode === "forbidden") {
          return {
            code: "forbidden",
            message: tr2(
              { en: "This key's owner is not allowed to do this. Ask an owner or admin of your accessfy.ai team for access, or use a key from an account that has it.", tr: "Bu anahtar\u0131n sahibinin bu i\u015Fleme yetkisi yok. accessfy.ai ekibinizin sahibinden ya da y\xF6neticisinden yetki isteyin ya da yetkili bir hesab\u0131n anahtar\u0131n\u0131 kullan\u0131n.", nl: "De eigenaar van deze sleutel mag dit niet doen. Vraag een eigenaar of beheerder van uw accessfy.ai-team om toegang, of gebruik een sleutel van een account dat deze toegang heeft." }
            )
          };
        }
        if (has("run_page_limit")) {
          const lim = parsed?.limit;
          const n = typeof lim === "number" && Number.isInteger(lim) && lim > 0 && lim <= 1e5 ? lim : null;
          return {
            code: "run_page_limit",
            message: tr2({
              en: `${n !== null ? `Your plan scans at most ${n} ${n === 1 ? "page" : "pages"} per CI run` : "Your plan's page limit per CI run is reached"}. The remaining pages were not scanned and were not taken from your monthly allowance. Scan fewer pages with --max-pages, or upgrade at https://accessfy.ai/pricing.`,
              tr: `${n !== null ? `Plan\u0131n\u0131z CI ko\u015Fusu ba\u015F\u0131na en \xE7ok ${n} sayfa tarar` : "Plan\u0131n\u0131z\u0131n ko\u015Fu ba\u015F\u0131na sayfa s\u0131n\u0131r\u0131 doldu"}. Kalan sayfalar taranmad\u0131 ve ayl\u0131k hakk\u0131n\u0131zdan d\xFC\u015F\xFClmedi. --max-pages ile daha az sayfa taray\u0131n ya da https://accessfy.ai/pricing adresinden plan\u0131n\u0131z\u0131 y\xFCkseltin.`,
              nl: `${n !== null ? `Uw abonnement scant maximaal ${n} ${n === 1 ? "pagina" : "pagina's"} per CI-run` : "De paginalimiet per CI-run van uw abonnement is bereikt"}. De overige pagina's zijn niet gescand en niet van uw maandtegoed afgetrokken. Scan minder pagina's met --max-pages, of upgrade via https://accessfy.ai/pricing.`
            })
          };
        }
        if (has("upgrade_required")) {
          return {
            code: "upgrade_required",
            message: tr2(
              { en: "Your plan does not include this feature. Upgrade your plan at https://accessfy.ai/pricing to use it.", tr: "Plan\u0131n\u0131z bu \xF6zelli\u011Fi i\xE7ermiyor. Kullanmak i\xE7in plan\u0131n\u0131z\u0131 https://accessfy.ai/pricing adresinden y\xFCkseltin.", nl: "Uw abonnement bevat deze functie niet. Upgrade uw abonnement via https://accessfy.ai/pricing om deze te gebruiken." }
            )
          };
        }
        if (has("history_locked")) {
          return {
            code: "upgrade_required",
            message: tr2(
              { en: "This audit is older than the history your plan keeps (30 days on the free plan). Upgrade your plan at https://accessfy.ai/pricing or run a new audit.", tr: "Bu denetim plan\u0131n\u0131z\u0131n saklad\u0131\u011F\u0131 ge\xE7mi\u015Ften eski (\xFCcretsiz planda 30 g\xFCn). Plan\u0131n\u0131z\u0131 https://accessfy.ai/pricing adresinden y\xFCkseltin ya da yeni bir denetim \xE7al\u0131\u015Ft\u0131r\u0131n.", nl: "Deze audit is ouder dan de geschiedenis die uw abonnement bewaart (30 dagen bij het gratis abonnement). Upgrade uw abonnement via https://accessfy.ai/pricing of voer een nieuwe audit uit." }
            )
          };
        }
        if (has("signup_required")) {
          return {
            code: "signup_required",
            message: tr2(
              { en: "This needs a free accessfy.ai account. Create one at https://accessfy.ai/register, then create an API key.", tr: "Bunun i\xE7in \xFCcretsiz bir accessfy.ai hesab\u0131 gerekir. https://accessfy.ai/register adresinden hesap a\xE7\u0131p bir API anahtar\u0131 olu\u015Fturun.", nl: "Hiervoor is een gratis accessfy.ai-account nodig. Maak er een aan via https://accessfy.ai/register en maak daarna een API-sleutel." }
            )
          };
        }
        if (has("site_not_verified")) {
          return {
            code: "site_not_verified",
            message: tr2(
              { en: "This site is not verified in your accessfy.ai account. Add the site in the panel and verify that you own it, then try again.", tr: "Bu site accessfy.ai hesab\u0131n\u0131zda do\u011Frulanmam\u0131\u015F. Siteyi panelde ekleyip sahipli\u011Fini do\u011Frulay\u0131n, sonra yeniden deneyin.", nl: "Deze website is niet geverifieerd in uw accessfy.ai-account. Voeg de website toe in het dashboard, verifieer dat u de eigenaar bent en probeer het daarna opnieuw." }
            )
          };
        }
        if (rawCode === "") {
          return {
            code: "edge_blocked",
            message: tr2(
              { en: "Access was blocked before reaching Accessfy (for example by a firewall or proxy). Check your network or firewall rules and try again.", tr: "Eri\u015Fim accessfy.ai'ye ula\u015Fmadan engellendi (\xF6r. bir g\xFCvenlik duvar\u0131 ya da vekil sunucu). A\u011F\u0131n\u0131z\u0131 ya da g\xFCvenlik duvar\u0131 kurallar\u0131n\u0131 denetleyip yeniden deneyin.", nl: "De toegang is geblokkeerd voordat accessfy.ai werd bereikt (bijvoorbeeld door een firewall of proxy). Controleer uw netwerk- of firewallregels en probeer het opnieuw." }
            )
          };
        }
        return {
          code: "insufficient_scope",
          message: tr2(
            { en: `This API key does not have the \`${scope}\` scope. Create a key with that scope in the accessfy.ai panel (Settings \u2192 API keys) and update ACCESSFY_API_KEY.`, tr: `Bu API anahtar\u0131nda \`${scope}\` kapsam\u0131 yok. accessfy.ai panelinde (Ayarlar \u2192 API anahtarlar\u0131) bu kapsamla bir anahtar olu\u015Fturup ACCESSFY_API_KEY de\u011Ferini g\xFCncelleyin.`, nl: `Deze API-sleutel heeft niet de scope \`${scope}\`. Maak een sleutel met die scope in het accessfy.ai-dashboard (Instellingen \u2192 API-sleutels) en werk ACCESSFY_API_KEY bij.` }
          )
        };
      case 429: {
        if (rawCode === "quota_exceeded") {
          return {
            code: "quota_exceeded",
            message: tr2(
              { en: "Your monthly scan allowance is used up. Upgrade your plan at https://accessfy.ai/pricing or wait for it to renew next month.", tr: "Ayl\u0131k tarama hakk\u0131n\u0131z doldu. Plan\u0131n\u0131z\u0131 https://accessfy.ai/pricing adresinden y\xFCkseltin ya da gelecek ay yenilenmesini bekleyin.", nl: "Uw maandelijks scantegoed is op. Upgrade uw abonnement via https://accessfy.ai/pricing of wacht tot het volgende maand wordt vernieuwd." }
            )
          };
        }
        const ra = safeRetryAfter(retryAfter);
        return { code: "rate_limited", message: tr2({ en: "Too many requests in a short time.", tr: "K\u0131sa s\xFCrede \xE7ok fazla istek g\xF6nderildi.", nl: "Te veel aanvragen in korte tijd." }) + waitSentence(ra) };
      }
      case 413:
        return docTool ? { code: "too_large", message: tr2({ en: "The document is too large (the limit is a 50 MB file). Split or compress it and try again.", tr: "Belge \xE7ok b\xFCy\xFCk (s\u0131n\u0131r 50 MB dosya). B\xF6l\xFCp ya da k\xFC\xE7\xFClt\xFCp yeniden deneyin.", nl: "Het document is te groot (de limiet is een bestand van 50 MB). Splits of comprimeer het en probeer het opnieuw." }) } : { code: "too_large", message: tr2({ en: `The request is too large (the limit is ${PANEL_MAX_BODY_BYTES / 1e6} MB). Send a smaller input.`, tr: `\u0130stek \xE7ok b\xFCy\xFCk (s\u0131n\u0131r ${PANEL_MAX_BODY_BYTES / 1e6} MB). Daha k\xFC\xE7\xFCk bir girdi g\xF6nderin.`, nl: `De aanvraag is te groot (de limiet is ${PANEL_MAX_BODY_BYTES / 1e6} MB). Stuur kleinere invoer.` }) };
      case 503: {
        if (rawCode === "module_unavailable") {
          return {
            code: "engine_disabled",
            message: tr2(
              { en: "The audit engine is switched off on this accessfy.ai server. Try again later or contact your accessfy.ai administrator.", tr: "Denetim motoru bu accessfy.ai sunucusunda kapal\u0131. Daha sonra yeniden deneyin ya da accessfy.ai y\xF6neticinize ba\u015Fvurun.", nl: "De auditengine is uitgeschakeld op deze accessfy.ai-server. Probeer het later opnieuw of neem contact op met uw accessfy.ai-beheerder." }
            )
          };
        }
        const ra = safeRetryAfter(retryAfter);
        return { code: "unavailable", message: tr2({ en: "accessfy.ai is temporarily unavailable.", tr: "accessfy.ai ge\xE7ici olarak kullan\u0131lam\u0131yor.", nl: "accessfy.ai is tijdelijk niet beschikbaar." }) + waitSentence(ra) };
      }
      default: {
        const readable = rawCode ? readableCodeMessage(rawCode) ?? null : null;
        if (readable) return { code: "failed", message: readable };
        const c = rawCode ? safeCode(rawCode) : "";
        return status >= 500 ? { code: "unavailable", message: tr2({ en: "accessfy.ai could not complete the request because of a server error. Try again in a few minutes.", tr: "accessfy.ai sunucu hatas\u0131 nedeniyle iste\u011Fi tamamlayamad\u0131. Birka\xE7 dakika sonra yeniden deneyin.", nl: "accessfy.ai kon de aanvraag niet voltooien door een serverfout. Probeer het over een paar minuten opnieuw." }) } : {
          code: "failed",
          message: tr2(
            { en: `accessfy.ai could not complete the request${c ? ` (${c})` : ""}. Check the input and try again; if it keeps happening, contact info@accessfy.ai.`, tr: `accessfy.ai iste\u011Fi tamamlayamad\u0131${c ? ` (${c})` : ""}. Girdiyi denetleyip yeniden deneyin; s\xFCrerse info@accessfy.ai adresine yaz\u0131n.`, nl: `accessfy.ai kon de aanvraag niet voltooien${c ? ` (${c})` : ""}. Controleer de invoer en probeer het opnieuw; blijft dit gebeuren, neem dan contact op met info@accessfy.ai.` }
          )
        };
      }
    }
  }
  // ─────────────────────────── alt katman ───────────────────────────
  async json(method, path, body, timeoutMs, acceptUnsuccessfulEnvelope = false) {
    let res;
    try {
      res = await this.raw(method, path, body, timeoutMs);
    } catch (err) {
      const timedOut = err instanceof Error && err.name === "AbortError";
      const secs = Math.round((timeoutMs ?? this.timeoutMs) / 1e3);
      throw new EngineError(
        this.engineExplicit ? tr2(
          { en: `Could not reach the local Accessfy engine (${this.baseUrl})${timedOut ? ` within ${secs} seconds` : ""}. Check that it is running and that --api-url / ACCESSFY_API_URL is right; remove ACCESSFY_API_URL to use the accessfy.ai panel.`, tr: `Yerel Accessfy motoruna (${this.baseUrl}) ula\u015F\u0131lamad\u0131${timedOut ? ` (${secs} saniye i\xE7inde)` : ""}. Motorun \xE7al\u0131\u015Ft\u0131\u011F\u0131n\u0131 ve --api-url / ACCESSFY_API_URL de\u011Ferini denetleyin; accessfy.ai panelini kullanmak i\xE7in ACCESSFY_API_URL de\u011Fi\u015Fkenini kald\u0131r\u0131n.`, nl: `De lokale Accessfy-engine (${this.baseUrl}) kon niet worden bereikt${timedOut ? ` binnen ${secs} seconden` : ""}. Controleer of deze draait en of --api-url / ACCESSFY_API_URL juist is; verwijder ACCESSFY_API_URL om het accessfy.ai-dashboard te gebruiken.` }
        ) : tr2(
          { en: `Could not reach accessfy.ai (${this.baseUrl})${timedOut ? ` within ${secs} seconds` : ""}. Check your internet connection and the ACCESSFY_PANEL_URL setting (default https://app.accessfy.ai), then try again.`, tr: `accessfy.ai'ye (${this.baseUrl}) ula\u015F\u0131lamad\u0131${timedOut ? ` (${secs} saniye i\xE7inde)` : ""}. \u0130nternet ba\u011Flant\u0131n\u0131z\u0131 ve ACCESSFY_PANEL_URL ayar\u0131n\u0131 (varsay\u0131lan https://app.accessfy.ai) denetleyip yeniden deneyin.`, nl: `accessfy.ai (${this.baseUrl}) kon niet worden bereikt${timedOut ? ` binnen ${secs} seconden` : ""}. Controleer uw internetverbinding en de instelling ACCESSFY_PANEL_URL (standaard https://app.accessfy.ai) en probeer het daarna opnieuw.` }
        ),
        null,
        "network"
      );
    }
    const text = await this.bodyText(res);
    let parsed = void 0;
    try {
      parsed = text ? JSON.parse(text) : void 0;
    } catch {
    }
    if (!res.ok) {
      const readable = readableErrorCode(parsed, text);
      const ra = safeRetryAfter(res.headers.get("Retry-After"));
      const busy = res.status === 429 || res.status === 503;
      const lead = busy ? tr2({ en: "The local Accessfy engine is busy or unavailable.", tr: "Yerel Accessfy motoru me\u015Fgul ya da kullan\u0131lam\u0131yor.", nl: "De lokale Accessfy-engine is bezet of niet beschikbaar." }) + waitSentence(ra) : tr2({ en: "The local Accessfy engine could not complete the request.", tr: "Yerel Accessfy motoru iste\u011Fi tamamlayamad\u0131.", nl: "De lokale Accessfy-engine kon de aanvraag niet voltooien." });
      throw new EngineError(`${lead}${readable ? ` ${readable}` : ""}`, res.status, busy ? res.status === 429 ? "rate_limited" : "unavailable" : res.status >= 500 ? "unavailable" : "failed");
    }
    const env = parsed;
    if (!env || typeof env !== "object") throw invalidResponseError(res.status);
    if (!env.success && !acceptUnsuccessfulEnvelope) throw failedError(env.error, res.status);
    return env.data;
  }
  async raw(method, path, body, timeoutMs, extraHeaders = {}, base = this.baseUrl, withAuth = true, externalSignal) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs ?? this.timeoutMs);
    const onExternalAbort = () => controller.abort();
    if (externalSignal) {
      if (externalSignal.aborted) controller.abort();
      else externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
    const headers = { Accept: "application/json", ...extraHeaders };
    if (body !== void 0) headers["Content-Type"] = "application/json";
    if (withAuth && this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`;
    try {
      const res = await this.fetchImpl(`${base}${path}`, {
        method,
        headers,
        body: body !== void 0 ? JSON.stringify(body) : void 0,
        signal: controller.signal,
        redirect: "error"
      });
      timer.unref?.();
      return res;
    } catch (err) {
      clearTimeout(timer);
      externalSignal?.removeEventListener("abort", onExternalAbort);
      throw err;
    }
  }
  /** Yanıt gövdesi (zaman aşımı/iptal gövde okurken de EngineError olur; ham AbortError sızmaz). */
  async bodyText(res) {
    try {
      return await res.text();
    } catch (err) {
      throw new EngineError(
        err instanceof Error && err.name === "AbortError" ? tr2({ en: "The answer from accessfy.ai timed out or was cancelled while it was being read. Try again.", tr: "accessfy.ai yan\u0131t\u0131 okunurken zaman a\u015F\u0131m\u0131na u\u011Frad\u0131 ya da iptal edildi. Yeniden deneyin.", nl: "Het antwoord van accessfy.ai is tijdens het lezen verlopen of geannuleerd. Probeer het opnieuw." }) : tr2({ en: "The answer from accessfy.ai could not be read (the connection may have dropped). Try again.", tr: "accessfy.ai yan\u0131t\u0131 okunamad\u0131 (ba\u011Flant\u0131 kopmu\u015F olabilir). Yeniden deneyin.", nl: "Het antwoord van accessfy.ai kon niet worden gelezen (de verbinding is mogelijk verbroken). Probeer het opnieuw." }),
        null,
        err instanceof Error && err.name === "AbortError" ? "aborted" : "network"
      );
    }
  }
};
function abortedError() {
  return new EngineError(tr2({ en: "The request was cancelled.", tr: "\u0130stek iptal edildi.", nl: "De aanvraag is geannuleerd." }), null, "aborted");
}
function invalidResponseError(status) {
  return new EngineError(
    tr2({ en: "accessfy.ai sent an answer this tool cannot read. Update the tool (npm i -g @accessfy/mcp) and try again.", tr: "accessfy.ai bu arac\u0131n okuyamad\u0131\u011F\u0131 bir yan\u0131t g\xF6nderdi. Arac\u0131 g\xFCncelleyip (npm i -g @accessfy/mcp) yeniden deneyin.", nl: "accessfy.ai stuurde een antwoord dat deze tool niet kan lezen. Werk de tool bij (npm i -g @accessfy/mcp) en probeer het opnieuw." }),
    status,
    "invalid_response"
  );
}
function failedError(code, status) {
  const c = typeof code === "string" ? safeCode(code) : "";
  const readable = c ? readableCodeMessage(c) : null;
  return new EngineError(
    readable ?? tr2(
      { en: `accessfy.ai could not finish the task${c ? ` (${c})` : ""}. Check that the page or file opens normally and try again.`, tr: `accessfy.ai i\u015Fi tamamlayamad\u0131${c ? ` (${c})` : ""}. Sayfan\u0131n ya da dosyan\u0131n normal a\xE7\u0131ld\u0131\u011F\u0131n\u0131 denetleyip yeniden deneyin.`, nl: `accessfy.ai kon de taak niet voltooien${c ? ` (${c})` : ""}. Controleer of de pagina of het bestand normaal opent en probeer het opnieuw.` }
    ),
    status,
    "failed"
  );
}

// ../mcp-server/src/scenario/playwright.ts
import { createRequire } from "node:module";
import { join as join6, resolve as resolve6 } from "node:path";
import { pathToFileURL } from "node:url";
var ScenarioSetupError = class extends Error {
  constructor(message, code) {
    super(message);
    this.code = code;
    this.name = "ScenarioSetupError";
  }
};
var PLAYWRIGHT_PACKAGES = ["playwright", "@playwright/test", "playwright-core"];
var PLAYWRIGHT_MISSING_TEXT = [
  "Scenarios run in a real browser with Playwright, and Playwright was not found in this project.",
  "Install it and its Chromium browser in your project, then run the command again:",
  "  npm install --save-dev playwright",
  "  npx playwright install chromium",
  "In GitHub Actions use: npx playwright install --with-deps chromium"
].join("\n");
var BROWSER_MISSING_TEXT = [
  "Playwright is installed, but its Chromium browser is not. Download it, then run the command again:",
  "  npx playwright install chromium",
  "In GitHub Actions use: npx playwright install --with-deps chromium"
].join("\n");
function isBrowserType(v) {
  return !!v && typeof v.launch === "function";
}
function chromiumOf(mod) {
  const m = mod;
  if (isBrowserType(m?.chromium)) return m.chromium;
  if (isBrowserType(m?.default?.chromium)) return m.default.chromium;
  return null;
}
async function loadChromium(from = [process.cwd()]) {
  for (const dir of from) {
    const req = createRequire(join6(resolve6(dir), "accessfy-scenario.cjs"));
    for (const name of PLAYWRIGHT_PACKAGES) {
      let file;
      try {
        file = req.resolve(name);
      } catch {
        continue;
      }
      try {
        const ch = chromiumOf(await import(pathToFileURL(file).href));
        if (ch) return ch;
      } catch {
      }
    }
  }
  throw new ScenarioSetupError(PLAYWRIGHT_MISSING_TEXT, "playwright_missing");
}
async function launchBrowser(type, headless) {
  try {
    return await type.launch({ headless });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/Executable doesn't exist|browserType\.launch: .*install|Please run the following command/i.test(msg)) {
      throw new ScenarioSetupError(BROWSER_MISSING_TEXT, "browser_missing");
    }
    const first = msg.replace(/\u001b\[[0-9;]*m/g, "").split("\n").find((l) => l.trim() !== "") ?? "unknown error";
    throw new ScenarioSetupError(`The browser could not start: ${first.slice(0, 300)}`, "launch_failed");
  }
}

// ../mcp-server/src/scenario/report.ts
function auditViews(results) {
  const out = [];
  for (const r of results) {
    if (r.step.kind !== "audit") continue;
    const name = r.step.name;
    const a = r.audit;
    const url = a?.url || r.url || "";
    if (a && "report" in a && isToolAuditReport(a.report)) {
      out.push({ n: r.n, name, url: a.url, page: normalizeScan(a.url, a.report), report: a.report });
      continue;
    }
    const why = r.status === "skipped" ? `not run: ${r.skippedBecause ?? "an earlier step failed"}` : (a && "error" in a ? a.error : r.error) ?? "the audit returned no result";
    out.push({ n: r.n, name, url, page: failedPage(url || `step ${r.n}`, why), report: null });
  }
  return out;
}
function scenarioOutcome(results, gateOpts, t) {
  const audits = auditViews(results);
  const gate = evaluateGate(audits.map((a) => a.page), gateOpts, t);
  const failedSteps = results.filter((r) => r.status === "failed");
  let exitCode = gate.exitCode;
  if (exitCode === EXIT.PASS && failedSteps.length > 0) exitCode = EXIT.SCAN_ERROR;
  return { audits, gate: { ...gate, exitCode, passed: exitCode === EXIT.PASS }, exitCode, failedSteps };
}
function stepTarget(step) {
  switch (step.kind) {
    case "goto":
      return step.url;
    case "click":
      return step.selector;
    case "fill":
      return step.selector;
    case "wait": {
      const w = step.for;
      return w.type === "ms" ? `${w.ms} ms` : w.type === "selector" ? `${w.selector}${w.state === "visible" ? "" : ` (${w.state})`}` : w.type === "url" ? `url ${w.url}` : `text "${w.text}"`;
    }
    case "audit":
      return step.name;
  }
}
function fillSource(step) {
  if (step.kind !== "fill") return null;
  return typeof step.value === "string" ? "text" : `env:${step.value.env}`;
}
function scenarioSarif(outcome, level, lang, now = /* @__PURE__ */ new Date()) {
  const runs = [];
  for (const a of outcome.audits) {
    if (!isToolAuditReport(a.report)) continue;
    const built = modelOf({ url: a.url, data: { score: a.report.score, report: a.report } }, level, now);
    if (!built || built.mode === "none") continue;
    const out = renderReport(built.model, { format: "sarif", exportMode: built.mode, lang, toolVersion: VERSION });
    if (!out.ok || out.text === null) continue;
    const log = JSON.parse(out.text);
    for (const run of log.runs ?? []) runs.push({ ...run, automationDetails: { id: `accessfy-scenario/step-${a.n}`, description: { text: `Step ${a.n}: ${a.name}` } } });
  }
  return { $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0", runs };
}

// ../mcp-server/src/scenario/render.ts
var plural3 = (n, one, many) => n === 1 ? one : many;
var TEXT2 = {
  en: {
    title: (name) => `Accessfy scenario \xB7 ${name}`,
    meta: (file, steps, audits, gate) => `${file} \xB7 ${steps} ${plural3(steps, "step", "steps")} \xB7 ${audits} ${plural3(audits, "audit", "audits")} \xB7 ${gate}`,
    running: (name, steps, headless) => `Running "${name}" (${steps} ${plural3(steps, "step", "steps")}) in Chromium${headless ? "" : " (visible window)"}\u2026`,
    stepLabel: (n, name) => `Step ${n} \xB7 ${name}`,
    fromEnv: (name) => `\u2190 ${name}`,
    typedText: "\u2190 text",
    notRun: "not run",
    auditSummary: (score2, n) => `score ${score2} \xB7 ${n} ${plural3(n, "violation", "violations")}`,
    auditFailed: "audit failed",
    auditsTitle: "Audits",
    colStep: "Step",
    colAudit: "Audit",
    stepFailed: (n, kind, why) => `Step ${n} (${kind}) failed: ${why}`,
    notRunLine: (k, why) => `${k} ${plural3(k, "step was", "steps were")} not run (${why}).`,
    final: (audits, lowest) => `${audits} ${plural3(audits, "audit", "audits")} \xB7 lowest score ${lowest}`,
    failedCount: (k) => `${k} ${plural3(k, "step", "steps")} failed`,
    snapshotNote: "Each audit checks the page as the browser shows it at that step (after scripts ran), with its linked CSS."
  },
  tr: {
    title: (name) => `Accessfy senaryosu \xB7 ${name}`,
    meta: (file, steps, audits, gate) => `${file} \xB7 ${steps} ad\u0131m \xB7 ${audits} denetim \xB7 ${gate}`,
    running: (name, steps, headless) => `"${name}" Chromium'da ko\u015Fuyor (${steps} ad\u0131m)${headless ? "" : " (g\xF6r\xFCn\xFCr pencere)"}\u2026`,
    stepLabel: (n, name) => `Ad\u0131m ${n} \xB7 ${name}`,
    fromEnv: (name) => `\u2190 ${name}`,
    typedText: "\u2190 metin",
    notRun: "ko\u015Fulmad\u0131",
    auditSummary: (score2, n) => `puan ${score2} \xB7 ${n} ihlal`,
    auditFailed: "denetim yap\u0131lamad\u0131",
    auditsTitle: "Denetimler",
    colStep: "Ad\u0131m",
    colAudit: "Denetim",
    stepFailed: (n, kind, why) => `Ad\u0131m ${n} (${kind}) yap\u0131lamad\u0131: ${why}`,
    notRunLine: (k, why) => `${k} ad\u0131m ko\u015Fulmad\u0131 (${why}).`,
    final: (audits, lowest) => `${audits} denetim \xB7 en d\xFC\u015F\xFCk puan ${lowest}`,
    failedCount: (k) => `${k} ad\u0131m yap\u0131lamad\u0131`,
    snapshotNote: "Her denetim, sayfay\u0131 o ad\u0131mda taray\u0131c\u0131n\u0131n g\xF6sterdi\u011Fi h\xE2liyle (betikler \xE7al\u0131\u015Ft\u0131ktan sonra) ba\u011Fl\u0131 CSS'iyle birlikte denetler."
  }
};
function scenarioText(lang) {
  return lang === "tr" ? TEXT2.tr : TEXT2.en;
}
var ACTION_WIDTH = 5;
function formatDuration(ms) {
  return ms < 1e3 ? `${Math.max(0, Math.round(ms))} ms` : `${(ms / 1e3).toFixed(1)} s`;
}
function icon2(style, status) {
  if (!style.color) return status === "ok" ? "ok  " : status === "failed" ? "FAIL" : "skip";
  return status === "ok" ? style.green("\u2713") : status === "failed" ? style.red("\u2717") : style.gray("\u2013");
}
function progressTargetWidth(steps, columns = 100) {
  const longest = Math.max(8, ...steps.map((st) => visibleWidth(sanitize(stepTarget(st)))));
  return Math.min(longest, Math.max(24, columns - 46));
}
function progressLine(ctx, r, total, targetWidth) {
  const { style, s } = ctx;
  const num2 = `${String(r.n).padStart(String(total).length)}/${total}`;
  const target = truncate(sanitize(stepTarget(r.step)), targetWidth);
  const targetCell = target + " ".repeat(Math.max(0, targetWidth - visibleWidth(target)));
  const secs = (r.status === "skipped" ? "" : formatDuration(r.ms)).padStart(7);
  let tail = "";
  if (r.status === "skipped") tail = style.gray(s.notRun);
  else if (r.status === "failed") tail = style.red(sanitize(r.error ?? ""));
  else if (r.audit && "report" in r.audit) {
    const rep = r.audit.report;
    const score2 = typeof rep?.score === "number" ? rep.score : null;
    const n = typeof rep?.counts?.wcagIssueCount === "number" ? rep.counts.wcagIssueCount : typeof rep?.counts?.issueCount === "number" ? rep.counts.issueCount : 0;
    tail = score2 === null ? style.gray(s.auditSummary("\u2014", n)) : scoreColor(style, score2)(s.auditSummary(fmtScore(score2, ctx.t.lang), n));
  } else {
    const src = fillSource(r.step);
    if (src !== null) tail = style.gray(src === "text" ? s.typedText : s.fromEnv(src.slice(4)));
  }
  return `  ${icon2(style, r.status)} ${style.gray(num2)}  ${style.bold(r.step.kind.padEnd(ACTION_WIDTH))}  ${style.cyan(targetCell)}  ${style.gray(secs)}${tail ? `  ${tail}` : ""}`.replace(/\s+$/, "");
}
function auditsTable(ctx, outcome) {
  const { t, s, style } = ctx;
  const width = ctx.columns ?? 100;
  const cap2 = (x) => x.charAt(0).toLocaleUpperCase(t.lang) + x.slice(1);
  const rows = [[s.colStep, s.colAudit, t.score, t.colResult, cap2(t.severity.critical), cap2(t.severity.serious), cap2(t.severity.moderate), cap2(t.severity.minor)]];
  outcome.audits.forEach((a, i) => {
    const p = a.page;
    const v = outcome.gate.pages[i];
    const result = !p.ok ? style.yellow(t.notScanned) : v?.passed ? style.green(t.passed) : style.red(t.failed);
    const score2 = p.score === null ? style.gray("\u2014") : scoreColor(style, p.score)(fmtScore(p.score, t.lang));
    rows.push([String(a.n), truncate(sanitize(a.name), Math.max(16, width - 70)), score2, result, ...severityCells(p)]);
  });
  return table(style, rows, ["right", "left", "right", "left", "right", "right", "right", "right"]);
}
function renderScenario(ctx, scenario, file, results, outcome, gateOpts, opts = {}) {
  const { t, s, style } = ctx;
  const measured = outcome.audits.filter((a) => a.page.ok);
  const lowest = measured.length ? Math.min(...measured.map((a) => a.page.score)) : null;
  const verdict = outcome.gate.passed ? style.bold(style.green(`${style.color ? "\u2713 " : ""}${t.passed}`)) : style.bold(style.red(`${style.color ? "\u2717 " : ""}${t.failed}`));
  const failedNav = outcome.failedSteps.filter((r) => r.step.kind !== "audit");
  const final = `${verdict}  ${s.final(outcome.audits.length, fmtScore(lowest, t.lang))}${outcome.failedSteps.length ? style.red(`  \xB7  ${s.failedCount(outcome.failedSteps.length)}`) : ""}`;
  if (opts.quiet) return final;
  const out = [
    style.bold(s.title(sanitize(scenario.name))),
    style.gray(s.meta(sanitize(file), scenario.steps.length, outcome.audits.length, gateLevelLabel(gateOpts.level, t.lang))),
    ""
  ];
  outcome.audits.forEach((a, i) => {
    const block = renderPage(ctx, { ...a.page, url: s.stepLabel(a.n, a.name) }, outcome.gate.pages[i]).split("\n");
    if (a.url) block.splice(1, 0, `  ${style.gray(sanitize(a.url))}`);
    out.push(block.join("\n"), "");
  });
  if (outcome.audits.length > 1) out.push(style.bold(s.auditsTitle), auditsTable(ctx, outcome).split("\n").map((l) => `  ${l}`).join("\n"), "");
  for (const r of failedNav) out.push(style.red(`${style.color ? "\u2717" : "!"} ${s.stepFailed(r.n, r.step.kind, sanitize(r.error ?? ""))}`));
  const skipped = results.filter((r) => r.status === "skipped");
  if (skipped.length) out.push(style.yellow(s.notRunLine(skipped.length, skipped[0]?.skippedBecause ?? "")));
  if (failedNav.length || skipped.length) out.push("");
  out.push(style.gray(s.snapshotNote), style.gray(t.footer), "", final);
  return out.join("\n");
}

// ../mcp-server/src/vendor/report-kit/inline-styles.ts
var INLINE_MAX_BYTES = 1024 * 1024;
var CSS_BUDGET_MARGIN = 16 * 1024;

// ../mcp-server/src/scenario/runner.ts
var HIDDEN = "[hidden]";
var MIN_REDACT_LENGTH = 4;
var FATAL_AUDIT_CODES = /* @__PURE__ */ new Set([
  "api_key_missing",
  "api_key_invalid",
  "api_key_expired",
  "account_read_only",
  "forbidden",
  "upgrade_required",
  "signup_required",
  "insufficient_scope",
  "quota_exceeded",
  "engine_disabled"
]);
function stepTimeoutSeconds(ms) {
  const s = ms / 1e3;
  return Number.isInteger(s) ? String(s) : s.toFixed(1);
}
function makeRedactor(secrets) {
  const list = [...new Set(secrets.filter((v) => v.length >= MIN_REDACT_LENGTH))].sort((a, b) => b.length - a.length);
  return (s) => {
    let out = s;
    for (const v of list) out = out.split(v).join(HIDDEN);
    return out;
  };
}
function friendlyStepError(err, step, timeoutMs, currentUrl) {
  const raw = err instanceof Error ? err.message : String(err);
  const clean = raw.replace(/\u001b\[[0-9;]*m/g, "");
  const timedOut = err instanceof Error && err.name === "TimeoutError" || /Timeout \d+ms exceeded/i.test(clean);
  const s = stepTimeoutSeconds(timeoutMs);
  if (timedOut) {
    switch (step.kind) {
      case "goto":
        return `The page did not finish loading within ${s} s: ${step.url}`;
      case "click":
        return `No visible, clickable element matched "${step.selector}" within ${s} s. Check the selector, or add a wait step before this one.`;
      case "fill":
        return `No editable field matched "${step.selector}" within ${s} s. Check the selector, or add a wait step before this one.`;
      case "wait": {
        const w = step.for;
        if (w.type === "selector") return `"${w.selector}" did not become ${w.state} within ${s} s.`;
        if (w.type === "url") return `The address did not change to "${w.url}" within ${s} s${currentUrl ? ` (the page is at ${currentUrl})` : ""}.`;
        if (w.type === "text") return `The text "${w.text}" did not appear on the page within ${s} s.`;
        return `Waiting took longer than ${s} s.`;
      }
      case "audit":
        return `The page did not settle within ${s} s, so it was not checked.`;
    }
  }
  const net = /net::(ERR_[A-Z_]+)/.exec(clean)?.[1];
  if (net && step.kind === "goto") {
    if (net === "ERR_CONNECTION_REFUSED") return `Could not open ${step.url}: nothing is listening at that address (connection refused). Start your app first.`;
    if (net === "ERR_NAME_NOT_RESOLVED") return `Could not open ${step.url}: the host name was not found.`;
    return `Could not open ${step.url} (${net}).`;
  }
  const first = clean.split("\n").map((l) => l.trim()).find((l) => l !== "" && !/^=+/.test(l)) ?? "unknown error";
  return first.replace(/^(page|locator|frame)\.\w+:\s*/i, "").slice(0, 300);
}
function collectLinkedCss() {
  const css = [];
  for (const sheet of Array.from(document.styleSheets)) {
    if (!sheet.href) continue;
    try {
      css.push(Array.from(sheet.cssRules).map((r) => r.cssText).join("\n"));
    } catch {
    }
  }
  return { css, title: document.title, url: location.href };
}
function inputTypeOf(selector) {
  try {
    const el = document.querySelector(selector);
    return el instanceof HTMLInputElement ? el.type : null;
  } catch {
    return null;
  }
}
function hasText(text) {
  return (document.body?.innerText ?? "").includes(text);
}
var SCRIPT_RE = /<script\b[^>]*>[\s\S]*?<\/script\s*>/gi;
function composeSnapshot(html, css, redact, limit) {
  const base = redact(html.replace(SCRIPT_RE, ""));
  const budget = limit - CSS_BUDGET_MARGIN;
  const baseBytes = Buffer.byteLength(JSON.stringify(base), "utf8");
  const cssText = redact(css.join("\n")).replace(/<\/style/gi, "<\\/style");
  if (cssText.trim() !== "") {
    const block = `<style data-accessfy-snapshot="linked-css">
${cssText}
</style>`;
    const withCss = /<\/head>/i.test(base) ? base.replace(/<\/head>/i, `${block}</head>`) : `${block}${base}`;
    const bytes = Buffer.byteLength(JSON.stringify(withCss), "utf8");
    if (bytes <= budget) return { html: withCss, cssIncluded: true, bytes };
  }
  return { html: base, cssIncluded: cssText.trim() === "", bytes: baseBytes };
}
function targetUrl(scenario, url) {
  return url.startsWith("/") && scenario.baseUrl ? new URL(url, scenario.baseUrl).toString() : url;
}
async function runStep(page2, scenario, step, value) {
  const timeout = scenario.timeoutMs;
  switch (step.kind) {
    case "goto":
      await page2.goto(targetUrl(scenario, step.url), { timeout, waitUntil: "load" });
      return;
    case "click":
      await page2.click(step.selector, { timeout });
      return;
    case "fill": {
      if (typeof step.value === "string") {
        const type = await page2.evaluate(inputTypeOf, step.selector).catch(() => null);
        if (type === "password") {
          throw new StepRefused(`"${step.selector}" is a password field. Do not write passwords in the scenario file: use value: { env: NAME } and set NAME in your environment.`);
        }
      }
      await page2.fill(step.selector, value(step), { timeout });
      return;
    }
    case "wait": {
      const w = step.for;
      if (w.type === "ms") await page2.waitForTimeout(w.ms);
      else if (w.type === "selector") await page2.waitForSelector(w.selector, { state: w.state, timeout });
      else if (w.type === "url") await page2.waitForURL(w.url, { timeout });
      else await page2.waitForFunction(hasText, w.text, { timeout });
      return;
    }
    case "audit":
      return;
  }
}
var StepRefused = class extends Error {
};
async function runScenario(scenario, deps, hooks = {}) {
  const now = deps.now ?? (() => Date.now());
  const secrets = [];
  for (const st of scenario.steps) if (st.kind === "fill" && typeof st.value !== "string") secrets.push(deps.env[st.value.env] ?? "");
  const redact = makeRedactor(secrets);
  const valueOf = (st) => st.kind !== "fill" ? "" : typeof st.value === "string" ? st.value : deps.env[st.value.env] ?? "";
  const limit = deps.bodyLimit ?? PANEL_MAX_BODY_BYTES;
  const results = [];
  const browser = await launchBrowser(deps.browserType, deps.headless ?? true);
  try {
    const context = await browser.newContext({ viewport: scenario.viewport, ...scenario.baseUrl ? { baseURL: scenario.baseUrl } : {}, locale: "en-US" });
    const page2 = await context.newPage();
    let stopReason = null;
    for (let i = 0; i < scenario.steps.length; i++) {
      const step = scenario.steps[i];
      const n = i + 1;
      if (stopReason !== null) {
        const r2 = { n, step, status: "skipped", ms: 0, url: null, skippedBecause: stopReason };
        if (step.kind === "audit") r2.audit = { name: step.name, url: "", error: stopReason };
        results.push(r2);
        hooks.onStepEnd?.(r2);
        continue;
      }
      hooks.onStepStart?.(n, step);
      const t0 = now();
      const safeUrl = () => {
        try {
          return redact(page2.url());
        } catch {
          return null;
        }
      };
      let r;
      try {
        await runStep(page2, scenario, step, valueOf);
        if (step.kind === "audit") {
          r = await auditStep(page2, scenario, step, n, deps, redact, limit, now, t0);
        } else {
          r = { n, step, status: "ok", ms: now() - t0, url: safeUrl() };
        }
      } catch (err) {
        const message = err instanceof StepRefused ? err.message : friendlyStepError(err, step, scenario.timeoutMs, safeUrl());
        r = { n, step, status: "failed", ms: now() - t0, url: safeUrl(), error: redact(message) };
        if (step.kind === "audit") r.audit = { name: step.name, url: safeUrl() ?? "", error: r.error };
      }
      if (r.status === "failed" && step.kind !== "audit") stopReason = `step ${n} failed`;
      else if (r.audit && "error" in r.audit && r.audit.code && FATAL_AUDIT_CODES.has(r.audit.code)) stopReason = `the audit in step ${n} was refused`;
      results.push(r);
      hooks.onStepEnd?.(r);
    }
    await context.close().catch(() => {
    });
  } finally {
    await browser.close().catch(() => {
    });
  }
  return results;
}
async function auditStep(page2, scenario, step, n, deps, redact, limit, now, t0) {
  await page2.waitForLoadState("load", { timeout: scenario.timeoutMs }).catch(() => {
  });
  const info = await page2.evaluate(collectLinkedCss, void 0);
  const html = await page2.content();
  const url = redact(info.url);
  const snap = composeSnapshot(html, info.css, redact, limit);
  if (snap.bytes + CSS_BUDGET_MARGIN > limit) {
    const kb = (b) => Math.ceil(b / 1024);
    const error = `The page is too large to check (${kb(snap.bytes)} KB; the limit is about ${Math.floor((limit - CSS_BUDGET_MARGIN) / 1024)} KB).`;
    return { n, step, status: "failed", ms: now() - t0, url, error, audit: { name: step.name, url, error } };
  }
  try {
    const report = await deps.audit({ html: snap.html, url, title: redact(info.title), cssIncluded: snap.cssIncluded, bytes: snap.bytes }, { step: n, name: step.name });
    return { n, step, status: "ok", ms: now() - t0, url, audit: { name: step.name, url, report, snapshot: { bytes: snap.bytes, cssIncluded: snap.cssIncluded } } };
  } catch (err) {
    const error = redact(err instanceof Error ? err.message : String(err));
    const code = typeof err.code === "string" ? err.code : void 0;
    return { n, step, status: "failed", ms: now() - t0, url, error, audit: { name: step.name, url, error, ...code ? { code } : {} } };
  }
}

// ../mcp-server/src/scenario/parse.ts
var ScenarioParseError = class extends Error {
  constructor(message, line) {
    super(message);
    this.line = line;
    this.name = "ScenarioParseError";
  }
};
function toPlain(n) {
  if (n.kind === "scalar") return n.value;
  if (n.kind === "seq") return n.items.map(toPlain);
  const o = {};
  for (const e of n.entries) o[e.key] = toPlain(e.value);
  return o;
}
function stripComment(raw) {
  let quote = null;
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i];
    if (quote) {
      if (quote === '"' && c === "\\") {
        i++;
        continue;
      }
      if (c === quote) {
        if (quote === "'" && raw[i + 1] === "'") {
          i++;
          continue;
        }
        quote = null;
      }
      continue;
    }
    if ((c === '"' || c === "'") && (i === 0 || /[\s:{[,-]/.test(raw[i - 1]))) quote = c;
    else if (c === "#" && (i === 0 || /\s/.test(raw[i - 1]))) return raw.slice(0, i);
  }
  return raw;
}
function splitLines(src) {
  const out = [];
  const raw = src.replace(/^﻿/, "").split(/\r?\n/);
  raw.forEach((r, i) => {
    const no = i + 1;
    const lead = /^[ \t]*/.exec(r)?.[0] ?? "";
    if (lead.includes("	") && r.trim() !== "") throw new ScenarioParseError(`Line ${no}: use spaces for indentation, not tabs.`, no);
    const text = stripComment(r).replace(/\s+$/, "");
    if (text.trim() === "") return;
    out.push({ no, indent: lead.length, text: text.slice(lead.length) });
  });
  return out;
}
var UNSUPPORTED_START = [
  [/^&/, "anchors (&name) are not supported in scenario files"],
  [/^\*/, "aliases (*name) are not supported in scenario files"],
  [/^!/, "tags (!tag) are not supported in scenario files"],
  [/^[|>][+-]?\d*$/, "block text (| or >) is not supported; write the value on one line in quotes"],
  [/^\?\s/, "complex keys (?) are not supported"],
  [/^%/, "YAML directives (%) are not supported"],
  [/^@|^`/, "a value cannot start with @ or `; put it in quotes"]
];
function checkUnsupported(text, line) {
  for (const [re, why] of UNSUPPORTED_START) if (re.test(text)) throw new ScenarioParseError(`Line ${line}: ${why}.`, line);
}
function plainScalar(text, line) {
  const t = text.trim();
  checkUnsupported(t, line);
  if (t === "" || t === "~" || t === "null" || t === "Null" || t === "NULL") return { kind: "scalar", line, value: null, quoted: false };
  if (t === "true" || t === "True" || t === "TRUE") return { kind: "scalar", line, value: true, quoted: false };
  if (t === "false" || t === "False" || t === "FALSE") return { kind: "scalar", line, value: false, quoted: false };
  if (/^[-+]?(?:0|[1-9][0-9]*)$/.test(t)) return { kind: "scalar", line, value: Number(t), quoted: false };
  if (/^[-+]?(?:0|[1-9][0-9]*)?\.[0-9]+(?:[eE][-+]?[0-9]+)?$/.test(t) || /^[-+]?(?:0|[1-9][0-9]*)[eE][-+]?[0-9]+$/.test(t)) {
    return { kind: "scalar", line, value: Number(t), quoted: false };
  }
  if (/:\s/.test(t)) throw new ScenarioParseError(`Line ${line}: a value contains ": " \u2014 put the value in quotes.`, line);
  return { kind: "scalar", line, value: t, quoted: false };
}
function readQuoted(s, at, line) {
  const q = s[at];
  let out = "";
  for (let i = at + 1; i < s.length; i++) {
    const c = s[i];
    if (q === "'") {
      if (c === "'") {
        if (s[i + 1] === "'") {
          out += "'";
          i++;
          continue;
        }
        return { value: out, end: i + 1 };
      }
      out += c;
      continue;
    }
    if (c === "\\") {
      const n = s[i + 1];
      i++;
      if (n === '"' || n === "\\" || n === "/") out += n;
      else if (n === "n") out += "\n";
      else if (n === "t") out += "	";
      else if (n === "r") out += "\r";
      else if (n === "u" && /^[0-9a-fA-F]{4}$/.test(s.slice(i + 1, i + 5))) {
        out += String.fromCharCode(parseInt(s.slice(i + 1, i + 5), 16));
        i += 4;
      } else throw new ScenarioParseError(`Line ${line}: unknown escape \\${n ?? ""} in a double-quoted value.`, line);
      continue;
    }
    if (c === '"') return { value: out, end: i + 1 };
    out += c;
  }
  throw new ScenarioParseError(`Line ${line}: a quoted value is not closed. Quoted values must end on the same line.`, line);
}
function inlineValue(text, line) {
  const t = text.trim();
  if (t.startsWith("{") || t.startsWith("[")) {
    const p = new FlowParser(t, line);
    const v = p.value();
    p.end();
    return v;
  }
  if (t.startsWith('"') || t.startsWith("'")) {
    const q = readQuoted(t, 0, line);
    if (t.slice(q.end).trim() !== "") throw new ScenarioParseError(`Line ${line}: unexpected text after a quoted value.`, line);
    return { kind: "scalar", line, value: q.value, quoted: true };
  }
  return plainScalar(t, line);
}
var FlowParser = class {
  constructor(s, line) {
    this.s = s;
    this.line = line;
  }
  i = 0;
  ws() {
    while (this.i < this.s.length && /\s/.test(this.s[this.i])) this.i++;
  }
  fail(why) {
    throw new ScenarioParseError(`Line ${this.line}: ${why}.`, this.line);
  }
  end() {
    this.ws();
    if (this.i < this.s.length) this.fail(`unexpected text "${this.s.slice(this.i, this.i + 12)}" after the value`);
  }
  value() {
    this.ws();
    const c = this.s[this.i];
    if (c === "{") return this.map();
    if (c === "[") return this.seq();
    if (c === '"' || c === "'") {
      const q = readQuoted(this.s, this.i, this.line);
      this.i = q.end;
      return { kind: "scalar", line: this.line, value: q.value, quoted: true };
    }
    const start = this.i;
    while (this.i < this.s.length && !/[,}\]]/.test(this.s[this.i])) {
      if (this.s[this.i] === ":" && /\s/.test(this.s[this.i + 1] ?? " ")) break;
      this.i++;
    }
    const raw = this.s.slice(start, this.i).trim();
    if (raw === "" && c !== void 0 && /[,}\]]/.test(c)) this.fail("a value is missing");
    return plainScalar(raw, this.line);
  }
  key() {
    this.ws();
    const c = this.s[this.i];
    if (c === '"' || c === "'") {
      const q = readQuoted(this.s, this.i, this.line);
      this.i = q.end;
      return q.value;
    }
    const start = this.i;
    while (this.i < this.s.length && this.s[this.i] !== ":" && !/[,{}[\]]/.test(this.s[this.i])) this.i++;
    const k = this.s.slice(start, this.i).trim();
    if (k === "") this.fail("a key is missing in { \u2026 }");
    return k;
  }
  map() {
    this.i++;
    const entries = [];
    const seen = /* @__PURE__ */ new Set();
    this.ws();
    if (this.s[this.i] === "}") {
      this.i++;
      return { kind: "map", line: this.line, entries };
    }
    for (; ; ) {
      const key = this.key();
      this.ws();
      if (this.s[this.i] !== ":") this.fail(`"${key}" needs a ":" and a value in { \u2026 }`);
      this.i++;
      if (seen.has(key)) this.fail(`the key "${key}" appears twice`);
      seen.add(key);
      entries.push({ key, line: this.line, value: this.value() });
      this.ws();
      const c = this.s[this.i];
      if (c === ",") {
        this.i++;
        continue;
      }
      if (c === "}") {
        this.i++;
        return { kind: "map", line: this.line, entries };
      }
      this.fail(c === void 0 ? "{ \u2026 } is not closed on this line" : `expected "," or "}" but found "${c}"`);
    }
  }
  seq() {
    this.i++;
    const items = [];
    this.ws();
    if (this.s[this.i] === "]") {
      this.i++;
      return { kind: "seq", line: this.line, items };
    }
    for (; ; ) {
      items.push(this.value());
      this.ws();
      const c = this.s[this.i];
      if (c === ",") {
        this.i++;
        continue;
      }
      if (c === "]") {
        this.i++;
        return { kind: "seq", line: this.line, items };
      }
      this.fail(c === void 0 ? "[ \u2026 ] is not closed on this line" : `expected "," or "]" but found "${c}"`);
    }
  }
};
function splitKey(text, line) {
  if (text.startsWith('"') || text.startsWith("'")) {
    const q = readQuoted(text, 0, line);
    const after = text.slice(q.end);
    if (/^\s*:(\s|$)/.test(after)) return { key: q.value, rest: after.replace(/^\s*:/, "").trim() };
    return null;
  }
  if (/^[{[]/.test(text)) return null;
  const m = /^([^\s#][^:]*?)\s*:(?:\s+(.*))?$/.exec(text);
  if (!m) return null;
  return { key: m[1].trim(), rest: (m[2] ?? "").trim() };
}
var BlockParser = class {
  constructor(lines) {
    this.lines = lines;
  }
  i = 0;
  get cur() {
    return this.lines[this.i];
  }
  parseDocument() {
    const first = this.cur;
    if (!first) throw new ScenarioParseError("The scenario file is empty.", null);
    if (first.text === "---") {
      this.i++;
      if (!this.cur) throw new ScenarioParseError("The scenario file is empty.", null);
    }
    const node = this.block(this.cur.indent);
    const left = this.cur;
    if (left) {
      if (left.text === "---" || left.text === "...") throw new ScenarioParseError(`Line ${left.no}: a scenario file holds one document; remove "${left.text}" and what follows, or split it into two files.`, left.no);
      throw new ScenarioParseError(`Line ${left.no}: unexpected indentation. Check that this line lines up with the lines above it.`, left.no);
    }
    return node;
  }
  isSeqItem(l) {
    return l.text === "-" || l.text.startsWith("- ");
  }
  block(indent) {
    const l = this.cur;
    if (this.isSeqItem(l)) return this.seq(indent);
    if (splitKey(l.text, l.no)) return this.map(indent);
    this.i++;
    return inlineValue(l.text, l.no);
  }
  /** `key:` sonrası değer: aynı satırda ya da alttaki girintili blokta. */
  valueAfterKey(rest, ownIndent, line) {
    if (rest !== "") return inlineValue(rest, line);
    const next = this.cur;
    if (next && next.indent > ownIndent) return this.block(next.indent);
    if (next && next.indent === ownIndent && this.isSeqItem(next)) return this.seq(ownIndent);
    return { kind: "scalar", line, value: null, quoted: false };
  }
  map(indent) {
    const start = this.cur;
    const entries = [];
    const seen = /* @__PURE__ */ new Set();
    while (this.cur && this.cur.indent === indent && !this.isSeqItem(this.cur)) {
      const l = this.cur;
      if (l.text === "---" || l.text === "...") break;
      const kv = splitKey(l.text, l.no);
      if (!kv) {
        checkUnsupported(l.text.trim(), l.no);
        throw new ScenarioParseError(`Line ${l.no}: expected "key: value".`, l.no);
      }
      if (seen.has(kv.key)) throw new ScenarioParseError(`Line ${l.no}: the key "${kv.key}" appears twice in the same block.`, l.no);
      seen.add(kv.key);
      this.i++;
      entries.push({ key: kv.key, line: l.no, value: this.valueAfterKey(kv.rest, indent, l.no) });
    }
    const after = this.cur;
    if (after && after.indent > indent) throw new ScenarioParseError(`Line ${after.no}: unexpected indentation. Check that this line lines up with the lines above it.`, after.no);
    return { kind: "map", line: start.no, entries };
  }
  seq(indent) {
    const start = this.cur;
    const items = [];
    while (this.cur && this.cur.indent === indent && this.isSeqItem(this.cur)) {
      const l = this.cur;
      const rest = l.text === "-" ? "" : l.text.slice(2);
      const restTrim = rest.trimStart();
      if (restTrim === "") {
        this.i++;
        const next = this.cur;
        items.push(next && next.indent > indent ? this.block(next.indent) : { kind: "scalar", line: l.no, value: null, quoted: false });
        continue;
      }
      const offset = indent + 2 + (rest.length - restTrim.length);
      if (restTrim === "-" || restTrim.startsWith("- ") || splitKey(restTrim, l.no)) {
        this.lines[this.i] = { no: l.no, indent: offset, text: restTrim };
        items.push(this.block(offset));
        continue;
      }
      this.i++;
      items.push(inlineValue(restTrim, l.no));
    }
    const after = this.cur;
    if (after && after.indent > indent) throw new ScenarioParseError(`Line ${after.no}: unexpected indentation. Check that this line lines up with the lines above it.`, after.no);
    return { kind: "seq", line: start.no, items };
  }
};
function parseYaml(src) {
  return new BlockParser(splitLines(src)).parseDocument();
}
function parseJson2(src) {
  const s = src.replace(/^﻿/, "");
  let i = 0;
  let line = 1;
  const fail = (why) => {
    throw new ScenarioParseError(`Line ${line}: ${why}.`, line);
  };
  const ws = () => {
    while (i < s.length) {
      const c = s[i];
      if (c === "\n") line++;
      else if (c !== " " && c !== "	" && c !== "\r") break;
      i++;
    }
  };
  const str4 = () => {
    let out = "";
    i++;
    while (i < s.length) {
      const c = s[i];
      if (c === '"') {
        i++;
        return out;
      }
      if (c === "\n") fail("a string is not closed on its line");
      if (c === "\\") {
        const n = s[i + 1];
        const map = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "	" };
        if (n !== void 0 && map[n] !== void 0) {
          out += map[n];
          i += 2;
          continue;
        }
        if (n === "u" && /^[0-9a-fA-F]{4}$/.test(s.slice(i + 2, i + 6))) {
          out += String.fromCharCode(parseInt(s.slice(i + 2, i + 6), 16));
          i += 6;
          continue;
        }
        fail("invalid escape in a string");
      }
      out += c;
      i++;
    }
    return fail("a string is not closed");
  };
  const value = () => {
    ws();
    const at = line;
    const c = s[i];
    if (c === "{") {
      i++;
      const entries = [];
      const seen = /* @__PURE__ */ new Set();
      ws();
      if (s[i] === "}") {
        i++;
        return { kind: "map", line: at, entries };
      }
      for (; ; ) {
        ws();
        if (s[i] !== '"') fail("expected a key in double quotes");
        const keyLine = line;
        const key = str4();
        ws();
        if (s[i] !== ":") fail(`expected ":" after "${key}"`);
        i++;
        if (seen.has(key)) fail(`the key "${key}" appears twice`);
        seen.add(key);
        entries.push({ key, line: keyLine, value: value() });
        ws();
        if (s[i] === ",") {
          i++;
          continue;
        }
        if (s[i] === "}") {
          i++;
          return { kind: "map", line: at, entries };
        }
        fail('expected "," or "}"');
      }
    }
    if (c === "[") {
      i++;
      const items = [];
      ws();
      if (s[i] === "]") {
        i++;
        return { kind: "seq", line: at, items };
      }
      for (; ; ) {
        items.push(value());
        ws();
        if (s[i] === ",") {
          i++;
          continue;
        }
        if (s[i] === "]") {
          i++;
          return { kind: "seq", line: at, items };
        }
        fail('expected "," or "]"');
      }
    }
    if (c === '"') return { kind: "scalar", line: at, value: str4(), quoted: true };
    const m = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][-+]?\d+)?)/.exec(s.slice(i));
    if (!m) return fail(c === void 0 ? "the file ends too early" : `unexpected "${c}"`);
    i += m[0].length;
    const t = m[0];
    return { kind: "scalar", line: at, value: t === "true" ? true : t === "false" ? false : t === "null" ? null : Number(t), quoted: false };
  };
  ws();
  if (i >= s.length) throw new ScenarioParseError("The scenario file is empty.", null);
  const root = value();
  ws();
  if (i < s.length) fail("unexpected text after the end of the JSON value");
  return root;
}
function parseScenarioText(src, fileName) {
  if (/\.json$/i.test(fileName)) return parseJson2(src);
  if (/\.ya?ml$/i.test(fileName)) return parseYaml(src);
  return /^\s*\{/.test(src.replace(/^﻿/, "")) ? parseJson2(src) : parseYaml(src);
}

// ../mcp-server/src/scenario/schema.ts
var SCENARIO_VERSION = 1;
var DEFAULT_STEP_TIMEOUT_MS = 15e3;
var MIN_STEP_TIMEOUT_MS = 1e3;
var MAX_STEP_TIMEOUT_MS = 12e4;
var MAX_WAIT_MS = 6e4;
var MAX_STEPS = 200;
var MAX_AUDITS = 50;
var MAX_SCENARIO_BYTES = 256 * 1024;
var DEFAULT_VIEWPORT = { width: 1280, height: 800 };
var MAX_ERRORS = 20;
var STEP_KINDS = ["goto", "click", "fill", "wait", "audit"];
var ScenarioValidationError = class extends Error {
  constructor(issues) {
    super(issues.map((i) => formatIssue(i)).join("\n"));
    this.issues = issues;
    this.name = "ScenarioValidationError";
  }
};
function formatIssue(i, file) {
  const where2 = [file ? i.line !== null ? `${file}:${i.line}` : file : i.line !== null ? `Line ${i.line}` : null, i.step !== null ? `step ${i.step}` : null].filter(Boolean).join(" \xB7 ");
  return where2 ? `${where2}: ${i.message}` : i.message;
}
var SECRET_FIELD_RE = /pass(?:word|wd|code|phrase)?\b|pwd|secret|token|api[-_ ]?key|otp\b|one[-_ ]?time|\bpin\b|credit|card[-_ ]?number|cvc|cvv|ssn/i;
var ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
function editDistance(a, b) {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const row2 = d[i];
      row2[j] = Math.min(d[i - 1][j] + 1, row2[j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
  }
  return d[a.length][b.length];
}
function suggest(word, known) {
  let best = null;
  let bestD = 3;
  for (const k of known) {
    const dd = editDistance(word.toLowerCase(), k.toLowerCase());
    if (dd < bestD) {
      bestD = dd;
      best = k;
    }
  }
  return best ? ` Did you mean "${best}"?` : "";
}
var quoteList = (xs) => xs.map((x) => `"${x}"`).join(", ");
function describe(n) {
  if (n.kind === "map") return "a block of keys";
  if (n.kind === "seq") return "a list";
  if (n.value === null) return "nothing";
  return typeof n.value === "string" ? "text" : typeof n.value === "number" ? "a number" : "true/false";
}
function hasCredentials(u) {
  return u.username !== "" || u.password !== "";
}
var Collector = class {
  issues = [];
  add(line, step, message) {
    if (this.issues.length < MAX_ERRORS) this.issues.push({ line, step, message });
  }
};
function str3(n) {
  return n && n.kind === "scalar" && typeof n.value === "string" ? n.value : null;
}
function entryMap(n) {
  const m = /* @__PURE__ */ new Map();
  if (n.kind === "map") for (const e of n.entries) m.set(e.key, e);
  return m;
}
function checkKeys(c, n, allowed, step, where2) {
  if (n.kind !== "map") return;
  for (const e of n.entries) {
    if (!allowed.includes(e.key)) c.add(e.line, step, `unknown key "${e.key}" in ${where2}.${suggest(e.key, allowed)} Allowed keys: ${quoteList(allowed)}.`);
  }
}
function nonEmptyText(c, n, line, step, what, hint = "") {
  if (!n || n.kind === "scalar" && n.value === null) {
    c.add(line, step, `${what} is missing.${hint}`);
    return null;
  }
  if (n.kind !== "scalar" || typeof n.value !== "string") {
    c.add(n.line, step, `${what} must be text, not ${describe(n)}.`);
    return null;
  }
  if (n.value.trim() === "") {
    c.add(n.line, step, `${what} is empty.`);
    return null;
  }
  if (n.value.length > 2e3) {
    c.add(n.line, step, `${what} is too long (at most 2000 characters).`);
    return null;
  }
  return n.value;
}
var SELECTOR_HINT = ' In YAML, a value that starts with # is a comment: put selectors in quotes, for example "#login".';
function selectorOf(c, value, line, step, kind) {
  if (value.kind === "map") {
    checkKeys(c, value, ["selector"], step, `"${kind}"`);
    const m = entryMap(value);
    return nonEmptyText(c, m.get("selector")?.value, value.line, step, `The selector of "${kind}"`, SELECTOR_HINT);
  }
  return nonEmptyText(c, value, line, step, `The selector of "${kind}"`, SELECTOR_HINT);
}
function validateGoto(c, value, line, step, baseUrl) {
  let raw;
  if (value.kind === "map") {
    checkKeys(c, value, ["url"], step, '"goto"');
    raw = nonEmptyText(c, entryMap(value).get("url")?.value, value.line, step, 'The address of "goto"');
  } else {
    raw = nonEmptyText(c, value, line, step, 'The address of "goto"');
  }
  if (raw === null) return null;
  const t = raw.trim();
  if (t.startsWith("/") && !t.startsWith("//")) {
    if (baseUrl === null) {
      c.add(value.line, step, `"${t}" is a path, so the scenario needs "baseUrl" (for example baseUrl: http://127.0.0.1:3000), or write the full address.`);
      return null;
    }
    return t;
  }
  let u;
  try {
    u = new URL(t);
  } catch {
    c.add(value.line, step, `"${t}" is not a valid address. Use a full http(s) address or a path that starts with /.`);
    return null;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    c.add(value.line, step, `only http and https addresses can be opened, not "${u.protocol}".`);
    return null;
  }
  if (hasCredentials(u)) {
    c.add(value.line, step, "the address must not contain a user name or password. Sign in with fill steps and keep the password in an environment variable.");
    return null;
  }
  return u.toString();
}
function validateFill(c, value, line, step) {
  if (value.kind !== "map") {
    c.add(line, step, '"fill" needs a selector and a value, for example: fill: { selector: "#email", value: you@example.com }');
    return null;
  }
  checkKeys(c, value, ["selector", "value"], step, '"fill"');
  const m = entryMap(value);
  const selector = nonEmptyText(c, m.get("selector")?.value, value.line, step, 'The selector of "fill"', SELECTOR_HINT);
  const v = m.get("value");
  if (!v) {
    c.add(value.line, step, '"fill" needs "value": text, or { env: NAME } to read it from an environment variable.');
    return null;
  }
  const vn = v.value;
  if (vn.kind === "map") {
    checkKeys(c, vn, ["env"], step, 'the "value" of "fill"');
    const name = str3(entryMap(vn).get("env")?.value);
    if (name === null) {
      c.add(vn.line, step, "write the environment variable name as { env: NAME }, for example { env: ADMIN_PASSWORD }.");
      return null;
    }
    if (!ENV_NAME_RE.test(name)) {
      c.add(vn.line, step, `"${name}" is not a valid environment variable name (letters, digits and _; it cannot start with a digit).`);
      return null;
    }
    return selector === null ? null : { selector, value: { env: name } };
  }
  if (vn.kind !== "scalar" || vn.value === null || typeof vn.value === "boolean") {
    c.add(vn.line, step, `the "value" of "fill" must be text or { env: NAME }, not ${describe(vn)}.`);
    return null;
  }
  const text = String(vn.value);
  if (selector !== null && SECRET_FIELD_RE.test(selector)) {
    c.add(vn.line, step, `"${selector}" looks like a password or secret field. Do not write secrets in the scenario file: use value: { env: NAME } and set NAME in your environment (or as a CI secret).`);
    return null;
  }
  return selector === null ? null : { selector, value: text };
}
var WAIT_STATES = ["visible", "hidden", "attached", "detached"];
function waitMs(c, n, step) {
  if (n.kind !== "scalar" || typeof n.value !== "number" || !Number.isInteger(n.value) || n.value < 0 || n.value > MAX_WAIT_MS) {
    c.add(n.line, step, `a wait time must be a whole number of milliseconds from 0 to ${MAX_WAIT_MS}.`);
    return null;
  }
  return n.value;
}
function validateWait(c, value, line, step) {
  if (value.kind === "scalar" && typeof value.value === "number") {
    const ms = waitMs(c, value, step);
    return ms === null ? null : { type: "ms", ms };
  }
  if (value.kind === "scalar") {
    const sel = nonEmptyText(c, value, line, step, 'What to wait for in "wait"', " Use a number of milliseconds, a selector, or { url: \u2026 } / { text: \u2026 }." + SELECTOR_HINT);
    return sel === null ? null : { type: "selector", selector: sel, state: "visible" };
  }
  if (value.kind !== "map") {
    c.add(value.line, step, '"wait" takes a number of milliseconds, a selector, or one of { selector: \u2026 }, { url: \u2026 }, { text: \u2026 }, { ms: \u2026 }.');
    return null;
  }
  checkKeys(c, value, ["selector", "state", "url", "text", "ms"], step, '"wait"');
  const m = entryMap(value);
  const given = ["selector", "url", "text", "ms"].filter((k2) => m.has(k2));
  if (given.length !== 1) {
    c.add(value.line, step, given.length === 0 ? '"wait" needs one of "selector", "url", "text" or "ms".' : `"wait" takes only one of ${quoteList(given)}; use separate wait steps.`);
    return null;
  }
  if (m.has("state") && !m.has("selector")) c.add(m.get("state").line, step, '"state" works only together with "selector".');
  const k = given[0];
  const n = m.get(k).value;
  if (k === "ms") {
    const ms = waitMs(c, n, step);
    return ms === null ? null : { type: "ms", ms };
  }
  if (k === "selector") {
    const sel = nonEmptyText(c, n, value.line, step, 'The selector of "wait"', SELECTOR_HINT);
    let state = "visible";
    const st = m.get("state");
    if (st) {
      const sv = str3(st.value);
      if (sv === null || !WAIT_STATES.includes(sv)) {
        c.add(st.line, step, `"state" must be one of ${quoteList(WAIT_STATES)}.`);
        return null;
      }
      state = sv;
    }
    return sel === null ? null : { type: "selector", selector: sel, state };
  }
  const text = nonEmptyText(c, n, value.line, step, k === "url" ? 'The address in "wait"' : 'The text in "wait"');
  if (text === null) return null;
  if (k === "url") {
    if (/^[a-z][a-z0-9+.-]*:/i.test(text) && !/^https?:/i.test(text)) {
      c.add(n.line, step, `only http and https addresses can be waited for, not "${text}".`);
      return null;
    }
    return { type: "url", url: text };
  }
  return { type: "text", text };
}
function validateAudit(c, value, line, step) {
  if (value.kind === "scalar" && (value.value === null || value.value === true)) return `Step ${step}`;
  if (value.kind === "map") {
    checkKeys(c, value, ["name"], step, '"audit"');
    const n = entryMap(value).get("name");
    if (!n) return `Step ${step}`;
    return nonEmptyText(c, n.value, value.line, step, 'The name of "audit"');
  }
  const name = nonEmptyText(c, value, line, step, 'The name of "audit"');
  return name === null ? null : name.slice(0, 120);
}
var TOP_KEYS = ["version", "name", "baseUrl", "timeout", "viewport", "steps"];
function validateScenario(root) {
  const c = new Collector();
  if (root.kind !== "map") {
    c.add(root.line, null, 'the scenario must be a block of keys with a "steps" list, for example:\nsteps:\n  - goto: https://example.com/login\n  - audit: Login page');
    throw new ScenarioValidationError(c.issues);
  }
  checkKeys(c, root, TOP_KEYS, null, "the scenario");
  const m = entryMap(root);
  const ver = m.get("version");
  if (ver && !(ver.value.kind === "scalar" && ver.value.value === SCENARIO_VERSION)) c.add(ver.line, null, `"version" must be ${SCENARIO_VERSION}.`);
  let name = "Scenario";
  const nm = m.get("name");
  if (nm) {
    const v = nonEmptyText(c, nm.value, nm.line, null, '"name"');
    if (v !== null) name = v.slice(0, 120);
  }
  let baseUrl = null;
  const bu = m.get("baseUrl");
  if (bu) {
    const raw = str3(bu.value);
    let u = null;
    try {
      u = raw ? new URL(raw) : null;
    } catch {
      u = null;
    }
    if (!u || u.protocol !== "http:" && u.protocol !== "https:") c.add(bu.line, null, '"baseUrl" must be a full http(s) address, for example http://127.0.0.1:3000.');
    else if (hasCredentials(u)) c.add(bu.line, null, '"baseUrl" must not contain a user name or password.');
    else baseUrl = u.toString();
  }
  let timeoutMs = DEFAULT_STEP_TIMEOUT_MS;
  const to = m.get("timeout");
  if (to) {
    const v = to.value;
    if (v.kind !== "scalar" || typeof v.value !== "number" || !Number.isInteger(v.value) || v.value < MIN_STEP_TIMEOUT_MS || v.value > MAX_STEP_TIMEOUT_MS) {
      c.add(to.line, null, `"timeout" must be a whole number of milliseconds from ${MIN_STEP_TIMEOUT_MS} to ${MAX_STEP_TIMEOUT_MS}.`);
    } else timeoutMs = v.value;
  }
  let viewport = { ...DEFAULT_VIEWPORT };
  const vp = m.get("viewport");
  if (vp) {
    const v = vp.value;
    const plain = toPlain(v);
    checkKeys(c, v, ["width", "height"], null, '"viewport"');
    const ok = (x, lo, hi) => typeof x === "number" && Number.isInteger(x) && x >= lo && x <= hi;
    if (v.kind !== "map" || !ok(plain?.width, 320, 3840) || !ok(plain?.height, 240, 2160)) {
      c.add(vp.line, null, '"viewport" must be { width: 320\u20133840, height: 240\u20132160 } in whole pixels.');
    } else viewport = { width: plain?.width, height: plain?.height };
  }
  const steps = [];
  const st = m.get("steps");
  if (!st) {
    c.add(root.line, null, 'the scenario has no "steps". Add a list of steps, for example:\nsteps:\n  - goto: https://example.com/login\n  - audit: Login page');
    throw new ScenarioValidationError(c.issues);
  }
  if (st.value.kind !== "seq" || st.value.items.length === 0) {
    c.add(st.line, null, '"steps" must be a list with at least one step (each line starts with "- ").');
    throw new ScenarioValidationError(c.issues);
  }
  if (st.value.items.length > MAX_STEPS) c.add(st.line, null, `a scenario can have at most ${MAX_STEPS} steps (this one has ${st.value.items.length}).`);
  st.value.items.slice(0, MAX_STEPS).forEach((item, idx) => {
    const n = idx + 1;
    if (item.kind !== "map") {
      const hint = item.kind === "scalar" && typeof item.value === "string" && STEP_KINDS.includes(item.value) ? ` Write it as "${item.value}: \u2026".` : "";
      c.add(item.line, n, `each step must be one action: ${quoteList(STEP_KINDS)}, for example "- click: '#save'".${hint}`);
      return;
    }
    if (item.entries.length !== 1) {
      const keys = item.entries.map((e2) => e2.key);
      const actions = keys.filter((k) => STEP_KINDS.includes(k));
      c.add(item.line, n, actions.length > 1 ? `a step can do only one action, but this one has ${quoteList(actions)}. Put each action in its own "- " line.` : `a step has one action key (${quoteList(STEP_KINDS)}), but this one has ${quoteList(keys)}. Indent the options under the action.`);
      return;
    }
    const e = item.entries[0];
    if (!STEP_KINDS.includes(e.key)) {
      c.add(e.line, n, `unknown action "${e.key}".${suggest(e.key, STEP_KINDS)} Actions: ${quoteList(STEP_KINDS)}.`);
      return;
    }
    const kind = e.key;
    switch (kind) {
      case "goto": {
        const url = validateGoto(c, e.value, e.line, n, baseUrl);
        if (url !== null) steps.push({ kind, line: e.line, url });
        break;
      }
      case "click": {
        const selector = selectorOf(c, e.value, e.line, n, "click");
        if (selector !== null) steps.push({ kind, line: e.line, selector });
        break;
      }
      case "fill": {
        const f = validateFill(c, e.value, e.line, n);
        if (f !== null) steps.push({ kind, line: e.line, selector: f.selector, value: f.value });
        break;
      }
      case "wait": {
        const w = validateWait(c, e.value, e.line, n);
        if (w !== null) steps.push({ kind, line: e.line, for: w });
        break;
      }
      case "audit": {
        const name2 = validateAudit(c, e.value, e.line, n);
        if (name2 !== null) steps.push({ kind, line: e.line, name: name2 });
        break;
      }
    }
  });
  if (c.issues.length === 0) {
    if (steps[0]?.kind !== "goto") c.add(steps[0]?.line ?? st.line, 1, 'the first step must be "goto" (open a page before anything else).');
    const audits = steps.filter((s) => s.kind === "audit").length;
    if (audits === 0) c.add(st.line, null, 'the scenario has no "audit" step, so nothing would be checked. Add "- audit: <name>" where the page is ready.');
    if (audits > MAX_AUDITS) c.add(st.line, null, `a scenario can have at most ${MAX_AUDITS} audit steps (this one has ${audits}).`);
  }
  if (c.issues.length) throw new ScenarioValidationError(c.issues);
  return { version: 1, name, baseUrl, timeoutMs, viewport, steps };
}
function loadScenario(text, fileName) {
  if (Buffer.byteLength(text, "utf8") > MAX_SCENARIO_BYTES) {
    throw new ScenarioValidationError([{ line: null, step: null, message: `the scenario file is larger than ${MAX_SCENARIO_BYTES / 1024} KB.` }]);
  }
  let root;
  try {
    root = parseScenarioText(text, fileName);
  } catch (err) {
    if (err instanceof ScenarioParseError) {
      throw new ScenarioValidationError([{ line: err.line, step: null, message: err.message.replace(/^Line \d+: /, "") }]);
    }
    throw err;
  }
  return validateScenario(root);
}
function envNamesOf(s) {
  const out = [];
  for (const st of s.steps) if (st.kind === "fill" && typeof st.value !== "string" && !out.includes(st.value.env)) out.push(st.value.env);
  return out;
}
function missingEnv(s, env) {
  return envNamesOf(s).filter((n) => (env[n] ?? "") === "");
}

// ../mcp-server/src/scenario/cli.ts
function engineAuditor(engine, level) {
  return async (snap) => {
    const report = await engine.callTool("accessfy_audit_page", { html: snap.html, level, max_findings: 50, language: uiLang() });
    if (!isToolAuditReport(report)) throw new Error("accessfy.ai returned no audit result for this step. Try again.");
    return report;
  };
}

// src/advanced/scenario.ts
var SCENARIO_COMMENT_MARKER = "<!-- accessfy-scenario -->";
var MAX_FINDING_ROWS = 10;
var SEV_LABEL = { critical: "Critical", serious: "Serious", moderate: "Moderate", minor: "Minor" };
function pathOf2(url) {
  try {
    const u = new URL(url);
    return `${u.pathname}${u.search}` || "/";
  } catch {
    return url;
  }
}
function stepResultCell(r) {
  if (r.status === "skipped") return "\u23ED\uFE0F not run";
  if (r.status === "failed") return `\u274C ${cell2(r.error ?? "failed", 160)}`;
  return `\u2705 ${formatDuration(r.ms)}`;
}
function scenarioMarkdown(scenario, file, results, outcome, gateOpts, t, opts = {}) {
  const passed = outcome.gate.passed;
  const lines = [];
  if (opts.logo) lines.push(logoMarkdown(), "");
  lines.push(`### ${passed ? "\u2705" : "\u274C"} Accessfy scenario: ${cell2(scenario.name, 80)} \u2014 ${passed ? "passed" : "failed"}`, "");
  const gate = [`WCAG 2.2 ${gateOpts.level}`, `${t.score} \u2265 ${gateOpts.minScore}`, ...gateOpts.failOn !== "none" ? [`${t.severity[gateOpts.failOn]}+`] : []].join(" \xB7 ");
  lines.push(`\`${cell2(file, 100)}\` \xB7 ${scenario.steps.length} steps \xB7 ${outcome.audits.length} audits \xB7 every page is checked at WCAG 2.2 AAA`, "");
  lines.push(`**${t.gateTitle}:** ${gate} \u2014 **${passed ? t.gatePassed : t.gateFailed}**`, "");
  lines.push("| Step | Audit | Page | Score | Violations | Critical | Serious | Moderate | Minor | Gate |", "|---:|---|---|---:|---:|---:|---:|---:|---:|---|");
  outcome.audits.forEach((a, i) => {
    const p = a.page;
    const v = outcome.gate.pages[i];
    if (!p.ok) {
      lines.push(`| ${a.n} | ${cell2(a.name, 60)} | ${a.url ? `\`${cell2(pathOf2(a.url), 60)}\`` : "\u2014"} | \u2014 | \u2014 | \u2014 | \u2014 | \u2014 | \u2014 | \u26A0\uFE0F Not checked: ${cell2(p.error ?? "error", 100)} |`);
      return;
    }
    lines.push(`| ${a.n} | ${cell2(a.name, 60)} | \`${cell2(pathOf2(a.url), 60)}\` | ${fmtScore(p.score, t.lang)} | ${p.total} | ${SEVERITIES.map((s) => p.bySeverity[s]).join(" | ")} | ${v?.passed ? "\u2705 Passed" : "\u274C Failed"} |`);
  });
  for (const a of outcome.audits) {
    const open = a.page.findings.filter((f) => !f.locked && f.kind !== "advisory").sort((x, y) => severityRank(y.severity) - severityRank(x.severity));
    if (!open.length) continue;
    lines.push("", `#### Step ${a.n} \xB7 ${cell2(a.name, 80)}`, "", "| Severity | Rule | WCAG | Element |", "|---|---|---|---|");
    for (const f of open.slice(0, MAX_FINDING_ROWS)) lines.push(`| ${SEV_LABEL[f.severity]} | ${cell2(f.rule, 40)} | ${cell2(f.criterion, 10)} | \`${cell2(f.selector, 80)}\` |`);
    if (open.length > MAX_FINDING_ROWS) lines.push("", `_\u2026and ${open.length - MAX_FINDING_ROWS} more in the SARIF report._`);
    if (a.page.lockedCount > 0) lines.push("", `\u{1F512} ${mdEscape(t.lockedNotice(a.page.lockedCount, "https://accessfy.ai/pricing"))}`);
  }
  lines.push("", `<details><summary>Steps (${results.length})</summary>`, "", "| # | Action | Target | Result |", "|---:|---|---|---|");
  for (const r of results) {
    const src = fillSource(r.step);
    const target = `\`${cell2(stepTarget(r.step), 80)}\`${src && src !== "text" ? ` \u2190 \`${cell2(src.slice(4), 60)}\`` : ""}`;
    lines.push(`| ${r.n} | ${r.step.kind} | ${target} | ${stepResultCell(r)} |`);
  }
  lines.push("", "</details>", "");
  lines.push("Each audit checks the page as the browser showed it at that step. Scores and counts are the same as in the Accessfy Chrome extension.");
  lines.push("", `_${t.footer}_`);
  if (opts.jobUrl) lines.push("", `[Full log of this run](${opts.jobUrl})`);
  return lines.join("\n");
}
async function runActionScenario(input2, io, deps = {}) {
  const t = messages(resolveLang(input2.lang, {}));
  const s = scenarioText("en");
  const fail = (msg, props = {}) => {
    io.command("error", msg, { title: "Accessfy scenario", ...props });
    io.setOutput("exit-reason", "scan-error");
    io.setOutput("passed", "false");
    return 1;
  };
  let text;
  try {
    text = await readWorkspaceFile(input2.root, input2.file);
  } catch (err) {
    return fail(`The scenario file could not be read: ${input2.file} (${err.message}).`);
  }
  if (text === null) return fail(`The scenario file was not found: ${input2.file}. The path is relative to the repository root; check out the repository first (actions/checkout).`);
  let scenario;
  try {
    scenario = loadScenario(text, input2.file);
  } catch (err) {
    if (!(err instanceof ScenarioValidationError)) throw err;
    for (const i of err.issues) io.command("error", `${i.step !== null ? `Step ${i.step}: ` : ""}${i.message}`, { title: "Accessfy scenario", file: input2.file, ...i.line !== null ? { line: String(i.line) } : {} });
    io.setOutput("exit-reason", "scan-error");
    io.setOutput("passed", "false");
    return 1;
  }
  if (input2.baseUrl) {
    scenario = { ...scenario, baseUrl: input2.baseUrl };
    io.log(`Scenario base address: ${input2.baseUrl} (the preview deployment).`);
  }
  const missing = missingEnv(scenario, input2.env);
  if (missing.length) {
    return fail(`Set ${missing.join(", ")} in the env of this step, for example:
  env:
    ${missing[0]}: \${{ secrets.${missing[0]} }}
Values from the environment are masked in the log and never written to the report.`);
  }
  for (const name of envNamesOf(scenario)) {
    const v = input2.env[name];
    if (v) io.command("add-mask", v);
  }
  let browserType;
  try {
    browserType = await (deps.loadBrowser ?? (() => loadChromium([input2.root, process.cwd()])))();
  } catch (err) {
    return fail(err instanceof ScenarioSetupError ? `${err.message}
Add these steps before the Accessfy step:
  - run: npm install --no-save playwright
  - run: npx playwright install --with-deps chromium` : err.message);
  }
  const engine = deps.engine ?? new EngineClient({ panelUrl: input2.apiUrl, apiKey: input2.apiKey });
  const plain = makeStyle(false);
  const width = progressTargetWidth(scenario.steps, 100);
  io.log(s.running(scenario.name, scenario.steps.length, true));
  let results;
  try {
    results = await runScenario(
      scenario,
      { browserType, headless: true, env: input2.env, audit: engineAuditor(engine, input2.level) },
      { onStepEnd: (r) => io.log(progressLine({ t, s, style: plain }, r, scenario.steps.length, width)) }
    );
  } catch (err) {
    return fail(err instanceof ScenarioSetupError ? err.message : `The scenario could not run: ${err.message}`);
  }
  const gateOpts = { level: input2.level, minScore: input2.minScore, failOn: input2.failOn, onlyNew: false };
  const outcome = scenarioOutcome(results, gateOpts, t);
  io.log("");
  io.log(renderScenario({ t, s, style: plain, columns: 120 }, scenario, input2.file, results, outcome, gateOpts));
  for (const r of outcome.failedSteps) io.command("warning", `Step ${r.n} (${r.step.kind}): ${r.error ?? "failed"}`, { title: "Accessfy scenario step", file: input2.file, line: String(r.step.line) });
  const measured = outcome.audits.filter((a) => a.page.ok);
  const lowest = measured.length ? Math.min(...measured.map((a) => a.page.score)) : null;
  io.setOutput("score", lowest === null ? "" : scoreOutputValue(lowest));
  io.setOutput("passed", String(outcome.gate.passed));
  io.setOutput("exit-reason", outcome.gate.passed ? "passed" : outcome.exitCode === 1 ? "gate-failed" : "scan-error");
  io.setOutput("pages-scanned", String(measured.length));
  io.setOutput("locked-count", String(outcome.audits.reduce((n, a) => n + a.page.lockedCount, 0)));
  const sarifPath = input2.sarifFile ?? "accessfy.sarif";
  const complete = outcome.audits.every((a) => a.page.ok);
  let sarifWritten = "";
  if (complete && sarifPath) {
    try {
      const lim = limitSarif(codeScanningSarif(scenarioSarif(outcome, input2.level, "en")));
      await writeWorkspaceFile(input2.root, sarifPath, JSON.stringify(lim.log, null, 2));
      sarifWritten = sarifPath;
    } catch (err) {
      io.command("warning", `The SARIF file was not written: ${err.message}`);
    }
  }
  io.setOutput("sarif-file", sarifWritten);
  io.setOutput("sarif-valid", String(sarifWritten !== ""));
  const jobUrl = input2.env.GITHUB_SERVER_URL && input2.env.GITHUB_REPOSITORY && input2.env.GITHUB_RUN_ID ? `${input2.env.GITHUB_SERVER_URL}/${input2.env.GITHUB_REPOSITORY}/actions/runs/${input2.env.GITHUB_RUN_ID}` : void 0;
  const summary = scenarioMarkdown(scenario, input2.file, results, outcome, gateOpts, t);
  io.setOutput("summary", summary);
  if (input2.summary) io.appendSummary(`${summary}
`);
  io.setOutput("comment-url", "");
  if (input2.comment) {
    const ctx = githubContextFrom(input2.env, input2.event, input2.githubToken);
    if (!ctx) {
      io.log("No pull request for this run, so no comment was written.");
    } else {
      try {
        const body = scenarioMarkdown(scenario, input2.file, results, outcome, gateOpts, t, { logo: true, ...jobUrl ? { jobUrl } : {} });
        const r = await upsertPrComment(ctx, body, deps.fetchImpl ?? fetch, void 0, SCENARIO_COMMENT_MARKER);
        io.log(`Scenario comment ${r.action}: ${r.url ?? `#${ctx.prNumber}`}`);
        if (r.url) io.setOutput("comment-url", r.url);
      } catch (err) {
        io.command("warning", `Pull request comment: ${err.message}`);
      }
    }
  }
  return outcome.gate.passed ? 0 : 1;
}

// src/index.ts
function input(name, fallback = "") {
  const v = process.env[`INPUT_${name.replace(/ /g, "_").toUpperCase()}`];
  return v !== void 0 && v.trim() !== "" ? v.trim() : fallback;
}
function setOutput(name, value) {
  const file = process.env.GITHUB_OUTPUT;
  if (!file) return;
  const delim = `ghadelim_${randomUUID2()}`;
  appendFileSync(file, `${name}<<${delim}
${value}
${delim}
`);
}
function command(kind, message, props = {}) {
  const p = Object.entries(props).map(([k, v]) => `${k}=${escapeCommandProperty(v)}`).join(",");
  process.stdout.write(`::${kind}${p ? " " + p : ""}::${escapeCommandData(message)}
`);
}
async function main() {
  const apiKey = input("api-key");
  if (apiKey) command("add-mask", apiKey);
  const root = await workspaceRoot(process.cwd());
  let event = null;
  try {
    event = process.env.GITHUB_EVENT_PATH ? JSON.parse(await readFile(process.env.GITHUB_EVENT_PATH, "utf8")) : null;
  } catch {
    event = null;
  }
  let apiUrl;
  try {
    apiUrl = assertSecureUrl(input("api-url", DEFAULT_PANEL_URL), "api-url");
  } catch (err) {
    command("error", err.message);
    return 1;
  }
  if (input("engine-url")) command("warning", "The `engine-url` input is deprecated and was ignored; the live view now opens through `api-url`. Remove `engine-url` from your workflow.");
  const level = input("level", "AA").toUpperCase();
  const thresholdRaw = input("threshold", "80");
  const threshold = parseThresholdInput(thresholdRaw) ?? Number.NaN;
  const failOnCriticalRaw = input("fail-on-critical", "true");
  const liveRaw = input("live", "false");
  const failOnCritical = parseBooleanInput(failOnCriticalRaw);
  const live = parseBooleanInput(liveRaw);
  const fixPrRaw = input("fix-pr", "false");
  const fixPr = parseBooleanInput(fixPrRaw);
  const fixPrMax = Number(input("fix-pr-max", "20"));
  const fixPrMinSeverity = input("fix-pr-min-severity", "minor").toLowerCase();
  const sarifFile = input("sarif-file", "accessfy.sarif");
  let dashboard = input("dashboard-url", "https://app.accessfy.ai").replace(/\/+$/, "");
  try {
    dashboard = assertSecureUrl(dashboard, "dashboard-url");
  } catch (err) {
    command("warning", `${err.message} The default dashboard address is used instead.`);
    dashboard = "https://app.accessfy.ai";
  }
  const listedUrls = parseUrls(input("urls"));
  let advInputs;
  try {
    advInputs = readAdvancedInputs(input);
  } catch (err) {
    command("error", err.message);
    return 1;
  }
  const t = messages(resolveLang(advInputs.lang, {}));
  const a = actionText(advInputs.lang);
  const resultLine = (s) => pageResultLine(t, pageOf(s), a);
  setActionLang(advInputs.lang);
  const reportLang = actionLangOf(advInputs.lang);
  let reportFormats;
  try {
    reportFormats = parseActionReportFormats(advInputs.report, reportLang);
    if (advInputs.reportDir) insideWorkspace(root, advInputs.reportDir);
    if (advInputs.reportDir) assertNoDotPath(root, advInputs.reportDir);
  } catch (err) {
    command("error", err.message);
    return 1;
  }
  let config = null;
  try {
    const explicit = advInputs.config ? insideWorkspace(root, advInputs.config) : void 0;
    config = await loadConfig(workspaceConfigReader(root), { startDir: root, explicit, maxDepth: 1 });
  } catch (err) {
    command("error", err.message);
    return 1;
  }
  if (config?.file) console.log(`Settings: ${config.file}`);
  const baselineTarget = advInputs.updateBaseline ? advInputs.baseline ?? config?.config.baseline : void 0;
  if (baselineTarget) {
    try {
      assertBaselineTarget(root, baselineTarget);
    } catch (err) {
      command("error", err.message);
      return 1;
    }
  }
  let previewTarget = null;
  if (process.env.GITHUB_EVENT_NAME === "deployment_status") {
    const pv = previewFromEvent(process.env.GITHUB_EVENT_NAME, event);
    if (!pv.ok) {
      command("notice", PREVIEW_SKIP_TEXT[pv.reason], { title: "Accessfy: preview check skipped" });
      setOutput("exit-reason", "skipped-no-preview");
      setOutput("passed", "");
      setOutput("sarif-valid", "false");
      setOutput("preview-url", "");
      return 0;
    }
    previewTarget = pv.target;
    setOutput("preview-url", pv.target.url);
    console.log(`Preview deployment: ${pv.target.url}${pv.target.environment ? ` (${pv.target.environment})` : ""}`);
  }
  if (!apiKey) {
    if (isForkPullRequest(process.env.GITHUB_EVENT_NAME, event)) {
      command("notice", FORK_SKIP_MESSAGE, { title: "Accessfy: check skipped" });
      setOutput("exit-reason", "skipped-no-key");
      setOutput("passed", "");
      setOutput("sarif-valid", "false");
      setOutput("summary", FORK_SKIP_MESSAGE);
      const summaryFile = process.env.GITHUB_STEP_SUMMARY;
      if (summaryFile && advInputs.summary) appendFileSync(summaryFile, `### Accessfy accessibility check skipped

${FORK_SKIP_MESSAGE}
`);
      return 0;
    }
    command("error", "The `api-key` input is empty. Create a key with the `audit:ci` scope in the dashboard under Settings \u2192 API keys, add it as a GitHub secret and pass `api-key: ${{ secrets.ACCESSFY_API_KEY }}`. If Dependabot started this run, add the same secret under Settings \u2192 Secrets and variables \u2192 Dependabot too.");
    return 1;
  }
  const scenarioInput = input("scenario");
  if (scenarioInput) {
    const scenarioFailOn = advInputs.failOn ?? config?.config.failOn ?? (failOnCritical === false ? "none" : "critical");
    const scenarioMin = advInputs.minScore ?? config?.config.minScore ?? threshold;
    if (!["A", "AA", "AAA"].includes(level) || !Number.isFinite(scenarioMin) || failOnCritical === null) {
      command("error", `Invalid input: level=${level} (use A, AA or AAA), threshold=${thresholdRaw} (a number from 0 to 100), fail-on-critical=${failOnCriticalRaw} (true or false). Fix the input in your workflow file.`);
      return 1;
    }
    if (listedUrls.length || advInputs.sitemap) console.log("Scenario mode: `urls` and `sitemap` are not used; the scenario file lists the pages.");
    return runActionScenario(
      {
        file: scenarioInput,
        root,
        apiUrl,
        apiKey,
        level,
        minScore: scenarioMin,
        failOn: parseFailOn(String(scenarioFailOn)) ?? "critical",
        baseUrl: previewTarget ? previewTarget.url : null,
        lang: advInputs.lang,
        summary: advInputs.summary,
        comment: advInputs.commentOnPr,
        githubToken: advInputs.githubToken ?? (input("github-token") || void 0),
        event,
        env: process.env,
        sarifFile
      },
      {
        log: (m) => console.log(m),
        command,
        setOutput,
        appendSummary: (md) => {
          const f = process.env.GITHUB_STEP_SUMMARY;
          if (f) appendFileSync(f, md);
        }
      }
    );
  }
  let urls;
  if (previewTarget) {
    const pv = previewUrls(previewTarget.url, input("preview-paths", "/"));
    if (pv.ignored.length) command("warning", `These preview-paths were ignored (use paths that start with a single /): ${pv.ignored.join(", ")}`);
    if (listedUrls.length || advInputs.sitemap) console.log("Preview deployment: `urls` and `sitemap` are not used; the action checks `preview-paths` on the preview address.");
    urls = pv.urls;
  } else {
    try {
      const collected = await collectActionUrls(listedUrls, advInputs, config, t, httpSitemapFetcher());
      for (const n of collected.notes) console.log(n);
      urls = collected.urls;
    } catch (err) {
      command("error", err.message);
      return 1;
    }
  }
  if (!urls.length) {
    command("error", 'No URLs to scan: set `urls` or `sitemap` (or "urls" / "sitemap" in .accessfyrc.json).');
    return 1;
  }
  if (!["A", "AA", "AAA"].includes(level) || !Number.isFinite(threshold)) {
    command("error", `Invalid input: level=${level} (use A, AA or AAA), threshold=${thresholdRaw} (use a number from 0 to 100). Fix the input in your workflow file.`);
    return 1;
  }
  const badUrl = firstInvalidUrl(urls);
  if (badUrl !== null) {
    command("error", `Invalid URL: ${badUrl}. It must start with http:// or https:// and must not contain a user name or password.`);
    return 1;
  }
  if (fixPr === null || !Number.isInteger(fixPrMax) || fixPrMax < 1 || fixPrMax > 50 || !["critical", "serious", "moderate", "minor"].includes(fixPrMinSeverity)) {
    command("error", `Invalid input: fix-pr=${fixPrRaw} (use true or false), fix-pr-max (a whole number from 1 to 50), fix-pr-min-severity (critical, serious, moderate or minor). Fix the input in your workflow file.`);
    return 1;
  }
  if (failOnCritical === null || live === null) {
    command("error", `Invalid input: ${failOnCritical === null ? `fail-on-critical=${failOnCriticalRaw}` : `live=${liveRaw}`}. Use true or false.`);
    return 1;
  }
  const headers = { "Content-Type": "application/json", Accept: "application/json" };
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
  const post = async (url, body, extra = {}, timeoutMs = 18e4) => fetch(url, { method: "POST", headers: { ...headers, ...extra }, body: JSON.stringify(body), signal: AbortSignal.timeout(timeoutMs), redirect: "error" });
  let bridge = null;
  if (live) {
    try {
      const repo = process.env.GITHUB_REPOSITORY ?? "repo";
      const ref = process.env.GITHUB_REF_NAME ?? "";
      const r = await post(bridgeSessionsUrl(apiUrl), { source: "gh-action", title: `GitHub Action: ${repo}@${ref}`.slice(0, 200), target_url: urls[0] }, {}, 1e4);
      if (r.ok) {
        const b = (await r.json()).data;
        if (b && typeof b.session_id === "string" && typeof b.publish_token === "string") bridge = { ...b, watch_path: safeWatchPath(b.watch_path) ?? "" };
      }
    } catch {
    }
  }
  const pending = [];
  const emit = (type, data) => {
    if (bridge) pending.push({ type, data });
  };
  const flush = async () => {
    if (!bridge || pending.length === 0) return;
    const events = pending.splice(0, pending.length);
    const url = bridgeEventsUrl(apiUrl, bridge.session_id);
    const extra = { "X-Bridge-Token": bridge.publish_token };
    const send = (body) => postWithRetry(() => post(url, body, extra, 1e4), void 0, BRIDGE_RETRY_MAX_WAIT_MS);
    try {
      const res = await send({ events });
      if (res.status === 400) for (const e of events.slice(await acceptedCount(res))) await send(e);
    } catch {
    }
  };
  const watchUrl = bridge && bridge.watch_path ? `${dashboard}${bridge.watch_path}` : void 0;
  if (watchUrl) console.log(`Watch live: ${watchUrl}`);
  const scans = [];
  const ciRefHeaders = {};
  const ciBranch = safeCiBranch(process.env.GITHUB_REF_NAME);
  if (ciBranch) ciRefHeaders["X-CI-Branch"] = ciBranch;
  if (process.env.GITHUB_RUN_ID) ciRefHeaders["X-CI-Run-Id"] = process.env.GITHUB_RUN_ID.slice(0, 64);
  let done = 0;
  const scanOne = async (url) => {
    emit("progress", { percent: Math.round(done / urls.length * 100), message: `Scanning: ${url}` });
    await flush();
    const idemKey = randomUUID2();
    let scan;
    try {
      const res = await postWithRetry(
        () => fetch(ciScanUrl(apiUrl), {
          method: "POST",
          headers: { ...headers, "Idempotency-Key": idemKey, ...ciRefHeaders },
          body: JSON.stringify({ url, level, threshold_score: threshold, fail_on_critical: failOnCritical, include_sarif: true }),
          signal: AbortSignal.timeout(18e4),
          redirect: "error"
        }),
        void 0,
        SCAN_RETRY_MAX_WAIT_MS,
        { retry503: true, retryNetwork: true }
      );
      const text = await res.text();
      if (!res.ok) {
        const message = describeHttpError(res.status, text, res.headers.get("Retry-After"));
        throwPoolSignal(res.status, text, res.headers.get("Retry-After"), message);
        throw new Error(message);
      }
      const env = JSON.parse(text);
      const d = env?.data;
      if (!d || typeof d !== "object") throw new Error("The panel response is not in the expected shape (no data field).");
      const summaryText = typeof d.summary === "string" ? d.summary : "";
      const criteria = Array.isArray(d.failed_criteria) ? d.failed_criteria.filter((c) => typeof c === "string") : [];
      scan = {
        ...d,
        url,
        ok: env.success === true,
        // Yalnız boolean true geçer: "false" gibi metin/sayı truthy olup kapıyı açmasın.
        passed: d.passed === true,
        score: normalizeScore(d.score),
        failed_criteria: criteria,
        summary: summaryText,
        error: env.success === true ? void 0 : describeScanReason(d.reason, d.elements_scanned) ?? summaryText
      };
      emit("log", { message: `${url}: ${resultLine(scan)}` });
    } catch (err) {
      if (err instanceof RateLimitedError || err instanceof StopError) throw err;
      const base = err instanceof Error ? err.message : String(err);
      const cause = err instanceof Error && err.cause instanceof Error ? err.cause.message : "";
      const msg = cause && !base.includes(cause) ? `${base} (${cause})` : base;
      scan = { url, ok: false, score: null, passed: false, violations_count: 0, critical_count: 0, failed_criteria: [], summary: msg, error: msg };
      emit("error", { message: `${url}: ${msg}` });
    }
    done += 1;
    console.log(`::group::Scanned (${done}/${urls.length}): ${url}`);
    console.log(plainLogLine(scan.ok ? resultLine(scan) : `Error: ${scan.error ?? scan.summary}`));
    console.log("::endgroup::");
    return scan;
  };
  const pooled = await scanWithPool(urls, scanOne, t, {
    concurrency: advInputs.concurrency,
    onWait: (ms) => console.log(t.rateWait(Math.ceil(ms / 1e3)))
  });
  scans.push(...pooled.scans);
  const stopMessage = pooled.stop && pooled.stop.reason !== "multi_page" ? stopText(t, pooled.stop.reason, 0, pooled.stop.message) : null;
  const stoppedBeforeAnyScan = stopMessage !== null && !scans.some((s) => s.ok);
  const notScannedSuffix = pooled.notScanned.length ? ` \u2014 ${t.notScannedCount(pooled.notScanned.length)}` : "";
  if (stoppedBeforeAnyScan) {
    command("error", `${stopMessage}${notScannedSuffix}`);
  } else if (pooled.stop) {
    command("warning", `${pooled.stop.reason === "multi_page" ? t.multiPagePlan : pooled.stop.message}${notScannedSuffix}`);
  }
  const sarifCheck = sarifCompleteness(scans);
  for (const [i, s] of scans.entries()) scans[i] = applyLocalGate(s, { threshold, failOnCritical });
  let sarifWritten = false;
  let sarifTruncated = false;
  let sarifNote;
  if (sarifCheck.valid) {
    const full = codeScanningSarif(mergeSarif(scans.map((s) => s.sarif)));
    const lim = limitSarif(full);
    const merged = lim.log;
    if (lim.truncated) {
      sarifTruncated = true;
      sarifNote = `SARIF was shortened: the ${lim.kept} most severe of ${lim.total} results were written (GitHub code scanning limit: 25,000 results, 10 MB gzip; reason: ${lim.reason === "size" ? "size" : "count"}). The rest are only in this summary and in the dashboard.`;
      command("warning", sarifNote);
    }
    try {
      insideWorkspace(root, sarifFile);
      await writeWorkspaceFile(root, sarifFile, JSON.stringify(merged, null, 2));
      sarifWritten = true;
      console.log(`SARIF written: ${sarifFile} (${merged.runs[0].results.length} findings, ${merged.runs[0].tool.driver.rules?.length ?? 0} rules)`);
    } catch (err) {
      command("warning", `The SARIF file could not be written (${sarifFile}): ${err instanceof Error ? err.message : String(err)}. Check the \`sarif-file\` path.`);
    }
  } else {
    command(
      "warning",
      `SARIF file NOT written: ${sarifCheck.missing.length}/${scans.length} URLs have no valid SARIF (${sarifCheck.missing.join(", ")}). Uploading incomplete SARIF could close open code scanning alerts by mistake; make the upload step depend on the \`sarif-valid\` output.`
    );
  }
  let fin;
  try {
    const summaryFile = process.env.GITHUB_STEP_SUMMARY;
    fin = await finishAdvanced(
      {
        t,
        a,
        inputs: advInputs,
        config,
        level,
        threshold,
        failOnCritical,
        // GitHub girdi varsayılanını her zaman doldurur: varsayılandan farklı değer "açıkça verildi" sayılır (ayar dosyasını ezer).
        levelExplicit: level !== "AA",
        thresholdExplicit: threshold !== 80,
        failOnCriticalExplicit: failOnCritical !== true,
        scans,
        notScanned: pooled.notScanned,
        stop: pooled.stop,
        sarifFile: sarifWritten ? sarifFile : null,
        sarifNote,
        watchUrl
      },
      {
        // A5: okuma/yazma/klasör gerçek yol denetimli (dışarı gösteren bağ izlenmez).
        readFile: async (p) => {
          const text = await readWorkspaceFile(root, p);
          if (text === null) throw new Error(`file not found: ${p}`);
          return text;
        },
        writeFile: async (p, text) => void await writeWorkspaceFile(root, p, text),
        mkdir: async (p) => void await mkdirInWorkspace(root, p),
        appendSummary: summaryFile ? async (text) => appendFileSync(summaryFile, text) : void 0,
        event,
        env: process.env,
        cwd: root,
        warn: (m) => command("warning", m),
        info: (m) => console.log(m)
      }
    );
  } catch (err) {
    command("error", err.message);
    return 1;
  }
  const summary = fin.summary;
  const annotated = stoppedBeforeAnyScan ? scans.filter((s) => s.ok || s.error !== stopMessage) : scans;
  for (const ann of buildAnnotations(annotated, resultLine)) command(ann.level, ann.message, { title: ann.title });
  const kit = await writeActionReports(
    scans,
    { formats: reportFormats, dir: fin.outputs["report-dir"] || "accessfy-report", lang: reportLang, level },
    { apiUrl, apiKey, cwd: root }
  );
  for (const line of kit.info) console.log(line);
  for (const line of kit.errors) command("error", line);
  const reportFiles = [fin.outputs["report-files"] ?? "", ...kit.files].filter(Boolean).join("\n");
  const lowest = minScore(scans);
  const advancedActive = advancedGateActive(advInputs, config !== null && configActivatesCi(config.config));
  const gatePassed = advancedActive ? fin.passed : scans.every((s) => s.ok && s.passed) && pooled.notScanned.length === 0;
  const passed = gatePassed && kit.errors.length === 0;
  setOutput("score", lowest === null ? "" : scoreOutputValue(lowest));
  setOutput("passed", String(passed));
  setOutput("sarif-file", sarifWritten ? sarifFile : "");
  setOutput("sarif-valid", String(sarifWritten));
  setOutput("sarif-truncated", String(sarifTruncated));
  setOutput("summary", capSummary(summary));
  setOutput("new-count", fin.outputs["new-count"] ?? "");
  setOutput("fixed-count", fin.outputs["fixed-count"] ?? "");
  setOutput("locked-count", fin.outputs["locked-count"] ?? "");
  setOutput("ignored-count", fin.outputs["ignored-count"] ?? "");
  setOutput("pages-scanned", fin.outputs["pages-scanned"] ?? "");
  setOutput("stopped-early", fin.outputs["stopped-early"] ?? "");
  setOutput("exit-reason", passed ? "passed" : !gatePassed && fin.outputs["exit-reason"] !== "passed" ? fin.outputs["exit-reason"] ?? "" : gatePassed ? "report-error" : "gate-failed");
  setOutput("report-dir", fin.outputs["report-dir"] ?? "");
  setOutput("report-files", reportFiles);
  setOutput("comment-url", fin.outputs["comment-url"] ?? "");
  if (previewTarget) {
    const token = input("github-token") || void 0;
    const repo = process.env.GITHUB_REPOSITORY ?? "";
    const previewCommentOn = parseBooleanInput(input("preview-comment", "true")) !== false;
    if (token && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) {
      command("add-mask", token);
      try {
        const gctx = { apiUrl: (process.env.GITHUB_API_URL ?? "https://api.github.com").replace(/\/+$/, ""), token, repo };
        const pr = await findPullRequestForCommit(gctx, previewTarget.sha);
        if (!pr) {
          console.log("No open pull request uses this deployment's commit, so no comment was written.");
        } else if (pr.headRef.startsWith(FIX_BRANCH_PREFIX)) {
          const r = await recheckFixPr(pr.headRef, scans.map((s) => ({ url: s.url, before: null, after: s.ok ? { score: s.score, violations: s.violations_count } : null, ...s.ok ? {} : { error: s.error ?? "not checked" } })), { github: gctx });
          if (r) console.log(`Fix pull request rechecked: ${r.commentUrl ?? `#${r.prNumber}`}`);
        } else if (previewCommentOn) {
          const jobUrl = process.env.GITHUB_SERVER_URL && process.env.GITHUB_RUN_ID ? `${process.env.GITHUB_SERVER_URL}/${repo}/actions/runs/${process.env.GITHUB_RUN_ID}` : void 0;
          const body = previewComment(previewTarget, scans.map((s) => ({ url: s.url, ok: s.ok, score: s.score, passed: s.passed, violations: s.violations_count, critical: s.critical_count, error: s.error })), { level, threshold, jobUrl });
          const r = await upsertPreviewComment({ ...gctx, prNumber: pr.number }, body);
          console.log(`Preview comment ${r.action}: ${r.url ?? `#${pr.number}`}`);
          if (r.url) setOutput("comment-url", r.url);
        }
      } catch (err) {
        command("warning", `Preview comment: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
  }
  setOutput("fixes-applied", "0");
  setOutput("fix-pr-url", "");
  setOutput("fix-pr-branch", "");
  if (fixPr) {
    const token = input("github-token") || void 0;
    if (token) command("add-mask", token);
    const off = fixPrDisabledReason(process.env.GITHUB_EVENT_NAME, event, process.env, token);
    if (off) {
      command("notice", FIX_PR_DISABLED_TEXT[off], { title: "Accessfy: fix pull request skipped" });
    } else {
      try {
        const files = (await scanWorkspace(root)).files;
        const res = await runActionFixPr(
          {
            pages: scans.filter((s) => s.ok).map((s) => ({
              url: s.url,
              auditId: typeof s.audit_id === "string" ? s.audit_id : null,
              score: s.score,
              violations: s.violations_count
            })),
            max: fixPrMax,
            minSeverity: fixPrMinSeverity,
            dashboardUrl: dashboard
          },
          {
            panel: { apiUrl, apiKey },
            github: { apiUrl: (process.env.GITHUB_API_URL ?? "https://api.github.com").replace(/\/+$/, ""), token, repo: process.env.GITHUB_REPOSITORY },
            root,
            files,
            event,
            env: process.env
          }
        );
        setOutput("fixes-applied", String(res.applied));
        if (res.status === "nothing") {
          console.log(`Fix pull request: nothing could be applied automatically (${res.outcomes.length} issue${res.outcomes.length === 1 ? "" : "s"} need a person; see the dashboard).`);
        } else {
          setOutput("fix-pr-url", res.prUrl ?? "");
          setOutput("fix-pr-branch", res.branch ?? "");
          console.log(`Fix pull request ${res.status}: ${res.prUrl ?? res.branch} (${res.applied} fix${res.applied === 1 ? "" : "es"} applied)`);
        }
      } catch (err) {
        command("warning", `Fix pull request: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
  }
  if (bridge) {
    emit("scan_completed", liveScanCompletedData(scans, lowest));
    await flush();
    try {
      const closeUrl = bridgeCloseUrl(apiUrl, bridge.session_id);
      const closeExtra = { "X-Bridge-Token": bridge.publish_token };
      await postWithRetry(() => post(closeUrl, {}, closeExtra, 1e4), void 0, BRIDGE_RETRY_MAX_WAIT_MS);
    } catch {
    }
  }
  if (!gatePassed && !stoppedBeforeAnyScan) {
    const failedCount = advancedActive ? fin.gate.pages.filter((p) => !p.passed).length : scans.filter((s) => !(s.ok && s.passed)).length;
    command("error", `${a.gateFailed(failedCount, scans.length)}${pooled.notScanned.length ? ` (${t.notScannedCount(pooled.notScanned.length)})` : ""}`);
  }
  return passed ? 0 : 1;
}
main().then(
  (code) => process.exit(code),
  (err) => {
    command("error", `The Accessfy action stopped unexpectedly: ${err instanceof Error ? err.message : String(err)}. Re-run the job; if it happens again, contact info@accessfy.ai with the run link.`);
    process.exit(1);
  }
);
