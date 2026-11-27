import { getStore } from "@netlify/blobs";

// Code responsable : variable d'environnement ADMIN_CODE sur Netlify, sinon 0723
const adminCode = () => Netlify.env.get("ADMIN_CODE") || "0723";

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });

const clean = (v, n) => String(v ?? "").trim().slice(0, n);
const pseudo = (v) => clean(v, 40).replace(/^@+/, "").replace(/\s+/g, "").toLowerCase();

// Blocage après 5 mauvais codes en 10 minutes (par adresse IP)
async function verifierAdmin(req, context) {
  const rate = getStore("rate");
  const key = String(context.ip || "inconnu").replace(/[^a-zA-Z0-9]/g, "_");
  const now = Date.now();
  let r = await rate.get(key, { type: "json" });
  if (!r || now - r.t > 10 * 60 * 1000) r = { n: 0, t: now };
  if (r.n >= 5) return json({ error: "Trop d’essais, réessaie dans 10 minutes." }, 429);
  if (req.headers.get("x-admin-code") !== adminCode()) {
    r.n++;
    await rate.setJSON(key, r);
    return json({ error: "Code incorrect." }, 401);
  }
  if (r.n > 0) await rate.delete(key);
  return null;
}

export default async (req, context) => {
  const store = getStore("logs");

  if (req.method === "POST") {
    let b;
    try { b = await req.json(); } catch { return json({ error: "Requête invalide." }, 400); }
    const ts = Date.now();
    const entry = {
      ts,
      mod: pseudo(b.mod),
      cible: pseudo(b.cible),
      action: ["Mute", "Blocage", "Unmute", "Autre"].includes(b.action) ? b.action : "Autre",
      duree: clean(b.duree, 40),
      raison: clean(b.raison, 200),
    };
    if (!entry.mod || !entry.cible || !entry.raison)
      return json({ error: "Ton pseudo, le pseudo ciblé et la raison sont obligatoires." }, 400);
    await store.setJSON(`${String(ts).padStart(15, "0")}-${crypto.randomUUID().slice(0, 8)}`, entry);
    return json({ ok: true });
  }

  const refus = await verifierAdmin(req, context);
  if (refus) return refus;

  if (req.method === "GET") {
    const { blobs } = await store.list();
    const keys = blobs.map((b) => b.key).sort().reverse().slice(0, 500);
    const logs = (
      await Promise.all(keys.map(async (k) => {
        const e = await store.get(k, { type: "json" });
        return e ? { id: k, ...e } : null;
      }))
    ).filter(Boolean);
    return json({ logs });
  }

  if (req.method === "DELETE") {
    const id = new URL(req.url).searchParams.get("id");
    if (!id) return json({ error: "id manquant" }, 400);
    await store.delete(id);
    return json({ ok: true });
  }

  return json({ error: "Méthode non autorisée." }, 405);
};

export const config = { path: "/api/logs" };
