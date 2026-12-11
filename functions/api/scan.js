export async function onRequestPost({ request, env }) {
  if (!env.VT_API_KEY) return json({ error: "Brak konfiguracji klucza VirusTotal. Dodaj sekret VT_API_KEY w Cloudflare Pages." }, 500);
  let incoming;
  try { incoming = await request.formData(); } catch { return json({ error: "Nieprawidłowy formularz pliku." }, 400); }
  const file = incoming.get("file");
  if (!(file instanceof File)) return json({ error: "Nie wybrano pliku." }, 400);
  if (file.size === 0) return json({ error: "Plik jest pusty." }, 400);
  if (file.size > 32 * 1024 * 1024) return json({ error: "Limit tego skanera to 32 MB na plik." }, 413);
  const body = new FormData();
  body.append("file", file, file.name || "upload.bin");
  const upstream = await fetch("https://www.virustotal.com/api/v3/files", {
    method: "POST",
    headers: { "x-apikey": env.VT_API_KEY },
    body
  });
  const data = await upstream.json().catch(() => ({}));
  if (!upstream.ok) {
    const message = data?.error?.message || `VirusTotal zwrócił błąd ${upstream.status}.`;
    return json({ error: message }, upstream.status === 429 ? 429 : 502);
  }
  return json({ analysisId: data?.data?.id });
}
function json(data, status=200) {
  return new Response(JSON.stringify(data), {status, headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store"}});
}
