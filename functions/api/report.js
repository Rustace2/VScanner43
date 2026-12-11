export async function onRequestGet({ request, env }) {
  if (!env.VT_API_KEY) return json({ error: "Brak konfiguracji klucza VirusTotal." }, 500);
  const id = new URL(request.url).searchParams.get("id");
  if (!id || id.length > 500 || !/^[A-Za-z0-9_=-]+$/.test(id)) return json({ error: "Nieprawidłowy identyfikator analizy." }, 400);
  const analysisResponse = await fetch(`https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(id)}`, {
    headers: {"x-apikey":env.VT_API_KEY}
  });
  const analysis = await analysisResponse.json().catch(() => ({}));
  if (!analysisResponse.ok) return json({error:analysis?.error?.message || "Nie udało się pobrać statusu analizy."}, 502);
  const attributes = analysis?.data?.attributes || {};
  if (attributes.status !== "completed") return json({status:attributes.status || "queued"});
  const sha256 = attributes?.meta?.file_info?.sha256;
  if (!sha256) return json({status:"completed", report:null});
  const fileResponse = await fetch(`https://www.virustotal.com/api/v3/files/${sha256}`, {
    headers: {"x-apikey":env.VT_API_KEY}
  });
  const fileData = await fileResponse.json().catch(() => ({}));
  if (!fileResponse.ok) return json({error:fileData?.error?.message || "Analiza zakończona, ale nie udało się pobrać raportu pliku."}, 502);
  return json({status:"completed", report:fileData.data});
}
function json(data, status=200) {
  return new Response(JSON.stringify(data), {status, headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store"}});
}
