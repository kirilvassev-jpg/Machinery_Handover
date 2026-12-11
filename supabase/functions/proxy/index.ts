import { createClient } from "npm:@supabase/supabase-js@2.45.4";

const ALLOWED_ORIGIN = Deno.env.get("ALLOWED_ORIGIN") ?? "";
const SUPABASE_URL   = Deno.env.get("SUPABASE_URL") ?? "";
const SUPABASE_KEY   = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
// Разрешени домейни за вход (разделени със запетая). По подразбиране само raicommerce.bg
const EMAIL_DOMAINS  = (Deno.env.get("ALLOWED_EMAIL_DOMAINS") ?? "raicommerce.bg")
  .split(",").map((d) => d.trim().toLowerCase()).filter(Boolean);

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
    "confirmations-list", "confirmation-create", "price-history",
  ];
  if (!ALLOWED_ACTIONS.includes(action)) return json({ error: `Невалидно действие: ${action}` }, 400);

  // Кой съм аз (замества четенето на machinery_admins с публичния ключ)
  if (action === "whoami") {
    const a = await getAdmin(userEmail);
    return json({ email: userEmail, ...a }, 200);
  }

  // Списък с потвържденията – за всеки влязъл служител (както досега)
  if (action === "confirmations-list") {
    const { data, error } = await db.from("machinery_confirmations")
      .select("id, machine_kod, machine_name, recipient_name, direction, confirmed, confirmed_at, created_at")
      .order("created_at", { ascending: false });
    if (error) return json({ error: "Грешка при четене" }, 500);
    return json({ data }, 200);
  }

  // История на цените – за всеки влязъл (таксуване, справка, история на машината)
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
    return json({ data: all }, 200);
  }

  // Всичко по-долу изисква администратор
  const adm = await getAdmin(userEmail);
  if (!adm.isAdmin) {
    console.warn(`[proxy] ЗАБРАНЕНО: ${userEmail} → ${action}`);
    return json({ error: "Forbidden — изисква се администраторска роля" }, 403);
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
    if (action === "catalog-replace" && !adm.canImport) {
      console.warn(`[proxy] ЗАБРАНЕН импорт: ${userEmail}`);
      return json({ error: "Forbidden — няма право за импорт" }, 403);
    }
    const machines = body.machines as Array<{ kod: string; ime: string; kat: string; cena: number }> | undefined;
    if (!Array.isArray(machines) || machines.length === 0) return json({ error: "Невалидни данни — липсва масив machines" }, 400);

    // По желание: месец на влизане в сила на цените → запис в историята (само can_import).
    // Проверката е ПРЕДИ записа в каталога, за да не се изтрие каталогът при грешна дата.
    const validFrom = body.valid_from ? String(body.valid_from) : "";
    if (validFrom) {
      if (!adm.canImport) return json({ error: "Forbidden — няма право за промяна на цени" }, 403);
      if (!/^\d{4}-\d{2}-01$/.test(validFrom)) return json({ error: "Невалидна дата „важи от“ — трябва да е 1-во число на месец" }, 400);
      const now  = new Date();
      const vf   = new Date(validFrom + "T00:00:00Z");
      const minD = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1));
      const maxD = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 12, 1));
      if (isNaN(vf.getTime()) || vf < minD || vf > maxD) return json({ error: "Датата „важи от“ е извън разрешения период" }, 400);
    }

    const rows = machines.map((m) => ({ kod: m.kod, ime: m.ime, kat: m.kat, cena: m.cena, updated_at: new Date().toISOString() }));
    if (action === "catalog-replace") {
      const { error: delErr } = await db.from("machinery_catalog").delete().not("kod", "is", null);
      if (delErr) return json({ error: "Грешка при изтриване: " + delErr.message }, 500);
    }
    for (let i = 0; i < rows.length; i += 500) {
      const q = action === "catalog-replace"
        ? db.from("machinery_catalog").insert(rows.slice(i, i + 500))
        : db.from("machinery_catalog").upsert(rows.slice(i, i + 500), { onConflict: "kod" });
      const { error } = await q;
      if (error) return json({ error: "Грешка при запис: " + error.message }, 500);
    }

    let historyCount = 0;
    if (validFrom) {
      // Само редове с цена > 0 — празна или нулева цена не влиза в историята
      const hist = machines
        .filter((m) => m.kod && Number(m.cena) > 0)
        .map((m) => ({ kod: String(m.kod), cena: Number(m.cena), valid_from: validFrom, created_by: userEmail }));
      for (let i = 0; i < hist.length; i += 500) {
        const { error } = await db.from("machinery_price_history")
          .upsert(hist.slice(i, i + 500), { onConflict: "kod,valid_from" });
        if (error) return json({ error: "Каталогът е записан, но историята на цените не: " + error.message }, 500);
      }
      historyCount = hist.length;
    }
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
    return new Response(responseText, { status: flowRes.status, headers: { ...corsHeaders, "Content-Type": "application/json" } });
  } catch (e) {
    console.error("[proxy] Грешка:", e);
    return json({ error: "Грешка при свързване с Power Automate" }, 502);
  }
});
