import { createClient } from "npm:@supabase/supabase-js@2.45.4";

const ALLOWED_ORIGIN = Deno.env.get("ALLOWED_ORIGIN") ?? "";
const SUPABASE_URL   = Deno.env.get("SUPABASE_URL") ?? "";
const SUPABASE_KEY   = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
// Разрешени домейни за вход (разделени със запетая). По подразбиране само raicommerce.bg
const EMAIL_DOMAINS  = (Deno.env.get("ALLOWED_EMAIL_DOMAINS") ?? "raicommerce.bg")
  .split(",").map((d) => d.trim().toLowerCase()).filter(Boolean);
// Разрешен Microsoft 365 tenant (организацията). Без тази проверка потребител от ЧУЖДА организация
// може да си сложи нашия имейл в полето mail и да получи нашите права.
const ALLOWED_TENANTS = (Deno.env.get("ALLOWED_TENANT_IDS") ?? "0b822811-c53c-4f5e-9444-350c2fb3f935")
  .split(",").map((t) => t.trim().toLowerCase()).filter(Boolean);

// Чете tenant (tid) от токена. Подписът вече е проверен от Microsoft Graph (иначе /me връща грешка).
function tokenTenant(token: string): string {
  try {
    const part = token.split(".")[1] ?? "";
    const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
    const payload = JSON.parse(atob(b64 + "==".slice(0, (4 - b64.length % 4) % 4)));
    return String(payload.tid ?? "").toLowerCase();
  } catch { return ""; }
}

const db = createClient(SUPABASE_URL, SUPABASE_KEY);

const corsHeaders = {
  "Access-Control-Allow-Origin":  ALLOWED_ORIGIN || "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Max-Age":       "86400",
};

function json(data: unknown, status: number): Response {
  return new Response(JSON.stringify(data), {
    status, headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

// ───────── Проверка на Microsoft пропуска ПРИ MICROSOFT (Graph), с кеш 5 мин ─────────
const idCache = new Map<string, { email: string; until: number }>();
async function verifyMicrosoftUser(authHeader: string | null): Promise<string | null> {
  if (!authHeader?.startsWith("Bearer ")) return null;
  const token = authHeader.slice(7);
  const c = idCache.get(token);
  if (c && c.until > Date.now()) return c.email;
  try {
    const r = await fetch("https://graph.microsoft.com/v1.0/me?$select=mail,userPrincipalName", {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!r.ok) return null;
    const tid = tokenTenant(token);
    if (!ALLOWED_TENANTS.includes(tid)) {
      console.warn("[proxy] чужда организация (tenant):", tid || "няма");
      return null;
    }
    const u = await r.json();
    const email = String(u.mail || u.userPrincipalName || "").toLowerCase();
    const domain = email.split("@")[1] ?? "";
    if (!email || !EMAIL_DOMAINS.includes(domain)) {
      console.warn("[proxy] чужд домейн:", email);
      return null;
    }
    idCache.set(token, { email, until: Date.now() + 5 * 60000 });
    if (idCache.size > 500) idCache.clear();
    return email;
  } catch (e) {
    console.error("[proxy] Graph грешка:", e);
    return null;
  }
}

async function getAdmin(email: string) {
  let res = await db.from("machinery_admins").select("email, can_import").eq("email", email).maybeSingle();
  if (res.error) res = await db.from("machinery_admins").select("email").eq("email", email).maybeSingle() as any;
  return res.data ? { isAdmin: true, canImport: (res.data as any).can_import === true } : { isAdmin: false, canImport: false };
}

// ───────── Роля „Преглед“ (само четене, само едно направление) ─────────
// Таблица machinery_viewers (email, napravlenie). Администраторът винаги има предимство.
// Хвърля грешка, ако таблицата не може да се прочете — тогава заявката се отказва,
// вместо зрителят да бъде третиран като обикновен служител без ограничение.
async function getViewer(email: string): Promise<string | null> {
  const { data, error } = await db.from("machinery_viewers").select("napravlenie").eq("email", email).maybeSingle();
  if (error) throw new Error("machinery_viewers: " + error.message);
  if (!data) return null;
  const dir = String((data as any).napravlenie ?? "").trim();
  return dir || null;
}

// SharePoint колона „Направление“ (OData име на кирилската колона)
const SP_DIR_FIELD = "OData__x041d__x0430__x043f__x0440__x04";
// SharePoint понякога връща избор (choice) като обект { Value: "..." }
const normDir = (s: unknown) => {
  const v = s && typeof s === "object" ? (s as any).Value : s;
  return String(v ?? "").replace(/\s+/g, " ").trim().toLowerCase();
};

// Направление с ново име: зрителят на старото вижда и записите с новото (и обратно).
// ВиК Строителство и поддръжка → Райкомерс Сървисис ЕООД от 01.11.2026.
const DIR_GROUPS: string[][] = [
  ["ВиК Строителство и поддръжка", "Райкомерс Сървисис ЕООД"],
];
function dirNames(dir: string): string[] {
  const n = normDir(dir);
  const g = DIR_GROUPS.find((names) => names.some((x) => normDir(x) === n));
  return g ? g.slice() : [dir];
}

// Оставя само редовете от направлението на зрителя. Запазва формата на отговора на Flow.
function filterRowsByDir(raw: string, dir: string): string | null {
  let data: any;
  try { data = JSON.parse(raw); } catch { return null; }
  const want = new Set(dirNames(dir).map(normDir));
  const keep = (rows: any[]) => rows.filter((r) => r && want.has(normDir(r[SP_DIR_FIELD])));
  if (Array.isArray(data)) return JSON.stringify(keep(data));
  if (data && Array.isArray(data.value)) return JSON.stringify({ ...data, value: keep(data.value) });
  if (data && Array.isArray(data.body)) return JSON.stringify({ ...data, body: keep(data.body) });
  if (data && data.body && Array.isArray(data.body.value)) {
    return JSON.stringify({ ...data, body: { ...data.body, value: keep(data.body.value) } });
  }
  return null; // непознат формат → не връщаме нищо (по-добре празно, отколкото всички данни)
}

const SP_KOD_FIELD = "OData__x041a__x043e__x0434_"; // SharePoint колона „Код“

// Едно четене от SharePoint, споделено за кратко (15 сек) между заявките на зрителите,
// за да не чете вход на зрител SharePoint два пъти (за таблицата и за кодовете на машините).
let sharedRead: { text: Promise<string>; until: number } | null = null;
function readFlowTextShared(): Promise<string> {
  if (sharedRead && sharedRead.until > Date.now()) return sharedRead.text;
  const entry = { text: readFlowText(), until: Infinity }; // докато чете, важи; 15 сек след края
  sharedRead = entry;
  entry.text.then(
    () => { entry.until = Date.now() + 15000; },
    () => { if (sharedRead === entry) sharedRead = null; },
  );
  return entry.text;
}

// След зачисляване/отчисляване зрителите трябва да видят новите данни веднага
function invalidateViewerCaches() {
  sharedRead = null;
  kodCache.clear();
}

// Чете всички записи от SharePoint (Flow „Четене“) като текст
async function readFlowText(): Promise<string> {
  const readUrl = Deno.env.get("FLOW_READ_URL");
  if (!readUrl) throw new Error("FLOW_READ_URL не е зададен");
  const flowSecret = Deno.env.get("FLOW_SECRET");
  const r = await fetch(readUrl, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(flowSecret ? { secret: flowSecret } : {}),
  });
  if (!r.ok) throw new Error("Flow „Четене“ → " + r.status);
  return await r.text();
}

// Кодовете на машините, които някога са били в направлението на зрителя (кеш 2 мин).
// Кешира се и заявката в ход, за да не четат каталогът и цените SharePoint по два пъти.
const kodCache = new Map<string, { kods: Promise<Set<string>>; until: number }>();
function viewerKods(dir: string): Promise<Set<string>> {
  const c = kodCache.get(dir);
  if (c && c.until > Date.now()) return c.kods;
  const kods = (async () => {
    const filtered = filterRowsByDir(await readFlowTextShared(), dir);
    if (filtered === null) throw new Error("Непознат формат на данните");
    const set = new Set<string>();
    for (const r of extractRows(JSON.parse(filtered)) ?? []) {
      const k = r && r[SP_KOD_FIELD];
      if (k != null && String(k).trim()) set.add(String(k).trim());
    }
    return set;
  })();
  kodCache.set(dir, { kods, until: Date.now() + 2 * 60000 });
  const entry = kodCache.get(dir);
  kods.catch(() => { if (kodCache.get(dir) === entry) kodCache.delete(dir); }); // при грешка не пазим неуспешния резултат
  return kods;
}

function extractRows(data: any): any[] | null {
  if (Array.isArray(data)) return data;
  if (data && Array.isArray(data.value)) return data.value;
  if (data && Array.isArray(data.body)) return data.body;
  if (data && data.body && Array.isArray(data.body.value)) return data.body.value;
  return null;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CONFIRM_PUBLIC_FIELDS =
  "id, machine_kod, machine_name, category, direction, recipient_name, location, condition, assignment_date, employee_mit, confirmed, confirmed_at";

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method Not Allowed" }, 405);

  let body: Record<string, unknown> = {};
  try { body = await req.json(); } catch { /* празно тяло */ }

  const urlAction = new URL(req.url).pathname.split("/").pop()?.toLowerCase() ?? "";
  const action = (urlAction && urlAction !== "proxy" ? urlAction : String(body.action ?? "")).toLowerCase();

  // ═══ A. ПУБЛИЧНИ действия: потвърждение по линк (получателят няма вход) ═══
  if (action === "confirmation-get" || action === "confirmation-confirm") {
    const id = String(body.id ?? "");
    if (!UUID_RE.test(id)) return json({ error: "Невалиден линк" }, 400);

    if (action === "confirmation-get") {
      const { data, error } = await db.from("machinery_confirmations")
        .select(CONFIRM_PUBLIC_FIELDS).eq("id", id).maybeSingle();
      if (error) return json({ error: "Грешка при четене" }, 500);
      return json({ data }, 200);
    }
    // confirmation-confirm: само confirmed = true, само ако още не е потвърден
    const { data, error } = await db.from("machinery_confirmations")
      .update({ confirmed: true, confirmed_at: new Date().toISOString() })
      .eq("id", id).eq("confirmed", false).select("id");
    if (error) return json({ error: "Грешка при потвърждение" }, 500);
    console.log("[proxy] потвърдено:", id, data?.length ? "ok" : "вече потвърдено/няма");
    return json({ ok: true, updated: data?.length ?? 0 }, 200);
  }

  // ═══ B. Всички останали действия изискват ИСТИНСКИ Microsoft вход ═══
  const userEmail = await verifyMicrosoftUser(req.headers.get("Authorization"));
  if (!userEmail) return json({ error: "Unauthorized — невалиден или изтекъл токен" }, 401);
  console.log(`[proxy] потребител: ${userEmail} → ${action}`);

  const ALLOWED_ACTIONS = [
    "whoami", "read", "zachisli", "otchisli", "catalog-replace", "catalog-upsert",
    "confirmations-list", "confirmation-create", "price-history", "catalog",
    "viewers-list", "viewers-save", "viewers-delete",
  ];
  if (!ALLOWED_ACTIONS.includes(action)) return json({ error: `Невалидно действие: ${action}` }, 400);

  // Роля: администраторът има предимство; иначе проверяваме за „Преглед“
  const adm = await getAdmin(userEmail);
  let viewerDir: string | null = null;
  try {
    viewerDir = adm.isAdmin ? null : await getViewer(userEmail);
  } catch (e) {
    console.error("[proxy] грешка при проверка на ролята:", e);
    return json({ error: "Грешка при проверка на правата — опитайте отново" }, 503);
  }

  // Кой съм аз (замества четенето на machinery_admins с публичния ключ)
  if (action === "whoami") {
    return json({ email: userEmail, ...adm, isViewer: !!viewerDir, napravlenie: viewerDir }, 200);
  }

  // Каталог, цени и потвърждения — само за администратори и зрители.
  // Обикновен служител (или премахнат зрител) няма достъп до тях.
  if ((action === "catalog" || action === "price-history" || action === "confirmations-list")
      && !adm.isAdmin && !viewerDir) {
    console.warn(`[proxy] ЗАБРАНЕНО (няма роля): ${userEmail} → ${action}`);
    return json({ error: "Forbidden — нямате достъп до приложението" }, 403);
  }

  // Каталог с машини (вместо пряко четене с публичния ключ)
  // Зрителят получава само машините от своето направление.
  if (action === "catalog") {
    const { data, error } = await db.from("machinery_catalog")
      .select("kod, ime, kat, cena").order("kat").order("kod");
    if (error) return json({ error: "Грешка при четене на каталога" }, 500);
    if (!viewerDir) return json({ data: data ?? [] }, 200);
    try {
      const kods = await viewerKods(viewerDir);
      return json({ data: (data ?? []).filter((m: any) => kods.has(String(m.kod))) }, 200);
    } catch (e) {
      console.error("[proxy] каталог (преглед):", e);
      return json({ error: "Грешка при четене от SharePoint" }, 502);
    }
  }

  // Списък с потвържденията; зрителят вижда само своето направление
  if (action === "confirmations-list") {
    let q = db.from("machinery_confirmations")
      .select("id, machine_kod, machine_name, recipient_name, direction, assignment_date, confirmed, confirmed_at, created_at")
      .order("created_at", { ascending: false });
    if (viewerDir) q = q.in("direction", dirNames(viewerDir));
    const { data, error } = await q;
    if (error) return json({ error: "Грешка при четене" }, 500);
    // id-то служи и като ключ за публичното потвърждение по линк → само администраторите го получават
    const rows = adm.isAdmin ? data : (data ?? []).map(({ id: _id, ...rest }: any) => rest);
    return json({ data: rows }, 200);
  }

  // История на цените (таксуване, справка, история на машината)
  if (action === "price-history") {
    const all: unknown[] = [];
    for (let from = 0; ; from += 1000) {
      const { data, error } = await db.from("machinery_price_history")
        .select("kod, cena, valid_from")
        .order("kod", { ascending: true })
        .order("valid_from", { ascending: true })
        .range(from, from + 999);
      if (error) return json({ error: "Грешка при четене на цените" }, 500);
      all.push(...(data ?? []));
      if (!data || data.length < 1000) break;
    }
    if (!viewerDir) return json({ data: all }, 200);
    try {
      const kods = await viewerKods(viewerDir);
      return json({ data: all.filter((r: any) => kods.has(String(r.kod))) }, 200);
    } catch (e) {
      console.error("[proxy] цени (преглед):", e);
      return json({ error: "Грешка при четене от SharePoint" }, 502);
    }
  }

  // Зрител: само четене от SharePoint, филтрирано до неговото направление. Всичко друго – отказ.
  if (viewerDir) {
    if (action !== "read") {
      console.warn(`[proxy] ЗАБРАНЕНО (преглед): ${userEmail} → ${action}`);
      return json({ error: "Forbidden — акаунтът е само за преглед" }, 403);
    }
    try {
      const filtered = filterRowsByDir(await readFlowTextShared(), viewerDir);
      if (filtered === null) return json({ error: "Непознат формат на данните" }, 502);
      console.log(`[proxy] преглед: ${userEmail} → read (${viewerDir})`);
      return new Response(filtered, { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } });
    } catch (e) {
      console.error("[proxy] Грешка:", e);
      return json({ error: "Грешка при свързване с Power Automate" }, 502);
    }
  }

  // Всичко по-долу изисква администратор
  if (!adm.isAdmin) {
    console.warn(`[proxy] ЗАБРАНЕНО: ${userEmail} → ${action}`);
    return json({ error: "Forbidden — изисква се администраторска роля" }, 403);
  }

  // ═══ Управление на акаунтите „Преглед“ — само с право за импорт (can_import) ═══
  if (action === "viewers-list" || action === "viewers-save" || action === "viewers-delete") {
    if (!adm.canImport) {
      console.warn(`[proxy] ЗАБРАНЕНО управление на зрители: ${userEmail}`);
      return json({ error: "Forbidden — няма право за управление на достъпа" }, 403);
    }
    if (action === "viewers-save" || action === "viewers-delete") {
      const email = String(body.email ?? "").trim().toLowerCase();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return json({ error: "Невалиден имейл" }, 400);
      if (action === "viewers-save") {
        const domain = email.split("@")[1] ?? "";
        if (!EMAIL_DOMAINS.includes(domain)) return json({ error: "Имейлът трябва да е от домейн " + EMAIL_DOMAINS.join(", ") }, 400);
        const napravlenie = String(body.napravlenie ?? "").trim();
        if (!napravlenie) return json({ error: "Изберете направление" }, 400);
        const isAdm = await getAdmin(email);
        if (isAdm.isAdmin) return json({ error: "Този имейл е администратор — администраторите виждат всичко" }, 400);
        const { error } = await db.from("machinery_viewers").upsert({ email, napravlenie }, { onConflict: "email" });
        if (error) return json({ error: "Грешка при запис: " + error.message }, 400);
        console.log(`[proxy] зрител добавен/променен: ${email} → ${napravlenie} (от ${userEmail})`);
      } else {
        const { error } = await db.from("machinery_viewers").delete().eq("email", email);
        if (error) return json({ error: "Грешка при изтриване: " + error.message }, 500);
        console.log(`[proxy] зрител премахнат: ${email} (от ${userEmail})`);
      }
    }
    const { data, error } = await db.from("machinery_viewers")
      .select("email, napravlenie, created_at").order("napravlenie").order("email");
    if (error) {
      // Промяната (ако има) вече е записана; не бива да се отчете като неуспешна
      if (action !== "viewers-list") return json({ ok: true, data: null, warning: "Промяната е записана, но списъкът не се зареди" }, 200);
      return json({ error: "Грешка при четене" }, 500);
    }
    return json({ ok: true, data: data ?? [] }, 200);
  }

  if (action === "confirmation-create") {
    const b = body as Record<string, any>;
    const row = {
      machine_kod: b.kod ?? null, machine_name: b.ime ?? null, category: b.kat ?? null, price: b.cena ?? null,
      direction: b.dir ?? null, recipient_name: b.priel ?? null, location: b.mesto ?? null,
      assignment_date: b.assignment_date ?? null, employee_mit: b.sluzhitel || null,
      condition: b.sastoyanie || null, confirmed: false,
    };
    const { data, error } = await db.from("machinery_confirmations").insert(row).select("id").single();
    if (error) return json({ error: "Грешка при запис: " + error.message }, 500);
    return json({ id: data.id }, 200);
  }

  if (action === "catalog-replace" || action === "catalog-upsert") {
    // Всеки импорт (и пълен, и частичен) изисква право за импорт (can_import)
    if (!adm.canImport) {
      console.warn(`[proxy] ЗАБРАНЕН импорт: ${userEmail} → ${action}`);
      return json({ error: "Forbidden — няма право за импорт" }, 403);
    }
    const machines = body.machines as Array<{ kod: string; ime: string; kat: string; cena: number }> | undefined;
    if (!Array.isArray(machines) || machines.length === 0) return json({ error: "Невалидни данни — липсва масив machines" }, 400);

    // По желание: месец на влизане в сила на цените → запис в историята.
    const validFrom = body.valid_from ? String(body.valid_from) : "";
    if (validFrom) {
      if (!/^\d{4}-\d{2}-01$/.test(validFrom)) return json({ error: "Невалидна дата „важи от“ — трябва да е 1-во число на месец" }, 400);
      const now  = new Date();
      const vf   = new Date(validFrom + "T00:00:00Z");
      const minD = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1));
      const maxD = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 12, 1));
      if (isNaN(vf.getTime()) || vf < minD || vf > maxD) return json({ error: "Датата „важи от“ е извън разрешения период" }, 400);
    }

    // Каталог и история на цените в ЕДНА транзакция: при грешка нищо не се променя.
    const rows = machines.map((m) => ({ kod: m.kod, ime: m.ime, kat: m.kat, cena: m.cena }));
    const { data: res, error } = await db.rpc("machinery_catalog_import", {
      p_mode: action === "catalog-replace" ? "replace" : "upsert",
      p_rows: rows,
      p_valid_from: validFrom || null,
      p_user: userEmail,
    });
    if (error) {
      console.error(`[proxy] ${action} грешка:`, error);
      return json({ error: "Импортът не е записан (нищо не е променено): " + error.message }, 500);
    }
    const historyCount = Number((res as any)?.history ?? 0);
    console.log(`[proxy] ${action}: ${machines.length} машини от ${userEmail}` + (validFrom ? `, цени от ${validFrom}: ${historyCount}` : ""));
    return json({ ok: true, count: machines.length, history: historyCount }, 200);
  }

  // read / zachisli / otchisli → Power Automate
  const flowUrlMap: Record<string, string | undefined> = {
    read:     Deno.env.get("FLOW_READ_URL"),
    zachisli: Deno.env.get("FLOW_ZACHISLI_URL"),
    otchisli: Deno.env.get("FLOW_OTCHISLI_URL"),
  };
  const flowUrl = flowUrlMap[action];
  if (!flowUrl) return json({ error: "Грешна конфигурация — Flow URL не е зададен" }, 500);

  const payload = { ...((body.payload ?? body) as Record<string, unknown>) };
  delete payload.action;
  const flowSecret = Deno.env.get("FLOW_SECRET");
  if (flowSecret) payload.secret = flowSecret;

  try {
    const flowRes = await fetch(flowUrl, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
    });
    const responseText = await flowRes.text();
    console.log(`[proxy] Power Automate → ${flowRes.status}`);
    if (action !== "read" && flowRes.ok) invalidateViewerCaches();
    return new Response(responseText, { status: flowRes.status, headers: { ...corsHeaders, "Content-Type": "application/json" } });
  } catch (e) {
    console.error("[proxy] Грешка:", e);
    return json({ error: "Грешка при свързване с Power Automate" }, 502);
  }
});
