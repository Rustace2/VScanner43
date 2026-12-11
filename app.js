const $ = (id) => document.getElementById(id);
const input = $("fileInput"), dropzone = $("dropzone"), scanButton = $("scanButton");
let selected = null, allEngines = [], showAll = false, polling = false;

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes/1024).toFixed(1)} KB`;
  return `${(bytes/1048576).toFixed(2)} MB`;
}
function setFile(file) {
  if (!file) return;
  if (file.size > 32 * 1024 * 1024) {
    $("statusText").textContent = "Plik przekracza limit 32 MB. Wybierz mniejszy plik.";
    return;
  }
  selected = file;
  $("fileName").textContent = file.name;
  $("fileSize").textContent = formatSize(file.size);
  $("selectedFile").classList.remove("hidden");
  scanButton.disabled = false;
  $("statusText").textContent = "Plik gotowy do analizy";
}
function clearFile() {
  selected = null; input.value = "";
  $("selectedFile").classList.add("hidden");
  scanButton.disabled = true;
  $("statusText").textContent = "Wybierz plik, aby rozpocząć analizę";
}
dropzone.addEventListener("click", () => input.click());
dropzone.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); }});
input.addEventListener("change", () => setFile(input.files[0]));
$("removeFile").addEventListener("click", clearFile);
["dragenter","dragover"].forEach(type => dropzone.addEventListener(type, e => {e.preventDefault();dropzone.classList.add("dragover");}));
["dragleave","drop"].forEach(type => dropzone.addEventListener(type, e => {e.preventDefault();dropzone.classList.remove("dragover");}));
dropzone.addEventListener("drop", e => setFile(e.dataTransfer.files[0]));

async function api(path, options) {
  const response = await fetch(path, options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `Błąd serwera (${response.status})`);
  return data;
}
scanButton.addEventListener("click", async () => {
  if (!selected || polling) return;
  polling = true; scanButton.disabled = true;
  $("progressPanel").classList.remove("hidden");
  $("results").classList.add("hidden");
  $("statusText").textContent = "Przesyłanie pliku...";
  $("progressText").textContent = "Przesyłanie próbki do VirusTotal...";
  try {
    const form = new FormData(); form.append("file", selected, selected.name);
    const started = await api("/api/scan", {method:"POST", body:form});
    if (!started.analysisId) throw new Error("Serwer nie zwrócił identyfikatora analizy.");
    $("progressText").textContent = "Silniki bezpieczeństwa analizują próbkę. To może chwilę potrwać.";
    await pollReport(started.analysisId);
  } catch (error) {
    $("progressPanel").classList.add("hidden");
    $("statusText").textContent = error.message;
    scanButton.disabled = false;
  } finally { polling = false; }
});

async function pollReport(id) {
  // Public VirusTotal API has a low request quota; poll at a conservative interval.
  for (let attempt=0; attempt<12; attempt++) {
    if (attempt > 0) await new Promise(resolve => setTimeout(resolve, 18000));
    const data = await api(`/api/report?id=${encodeURIComponent(id)}`);
    if (data.status === "completed" && data.report) {
      $("progressPanel").classList.add("hidden");
      renderReport(data.report);
      return;
    }
    $("progressText").textContent = `Analiza nadal trwa${".".repeat((attempt%3)+1)}`;
  }
  throw new Error("Analiza trwa dłużej niż zwykle. Spróbuj ponownie za chwilę.");
}
function renderReport(report) {
  const attrs = report.attributes || {};
  const stats = attrs.last_analysis_stats || {};
  allEngines = Object.entries(attrs.last_analysis_results || {}).map(([name, item]) => ({name, ...item}));
  const malicious = stats.malicious || 0, suspicious = stats.suspicious || 0;
  const harmless = stats.harmless || 0, undetected = stats.undetected || 0;
  const total = malicious+suspicious+harmless+undetected+(stats.timeout||0)+(stats.failure||0)+(stats.type_unsupported||0);
  $("detectionCount").textContent = `${malicious+suspicious}/${total}`;
  $("maliciousStat").textContent = malicious;
  $("suspiciousStat").textContent = suspicious;
  $("cleanStat").textContent = harmless;
  $("undetectedStat").textContent = undetected;
  const bad = malicious+suspicious > 0;
  $("verdictCard").style.borderColor = bad ? "#77394d" : "#315c4b";
  $("verdictTag").textContent = bad ? "WYKRYTO NIEPRAWIDŁOWOŚCI" : "ANALIZA ZAKOŃCZONA";
  $("verdictTag").style.color = bad ? "#ff8da0" : "#9eddbd";
  $("verdictTitle").textContent = malicious ? "Wykryto potencjalne zagrożenie" : suspicious ? "Plik wymaga ostrożności" : "Brak wykryć";
  $("verdictDescription").textContent = bad
    ? "Co najmniej jeden silnik oznaczył plik jako złośliwy lub podejrzany. Sprawdź nazwy wykryć poniżej; pojedyncze detekcje mogą być fałszywym alarmem."
    : "Dostępne silniki nie zgłosiły zagrożenia. Brak wykryć nie jest gwarancją bezpieczeństwa.";
  $("resultName").textContent = selected?.name || attrs.meaningful_name || "Nieznany";
  $("resultSize").textContent = formatSize(attrs.size || selected?.size || 0);
  $("resultHash").textContent = attrs.sha256 || "Brak danych";
  $("analysisDate").textContent = attrs.last_analysis_date ? new Date(attrs.last_analysis_date*1000).toLocaleString("pl-PL") : "Ostatnia analiza";
  $("engineSummary").textContent = `${allEngines.length} silników w raporcie`;
  renderEngines();
  $("results").classList.remove("hidden");
  $("results").scrollIntoView({behavior:"smooth",block:"start"});
  $("statusText").textContent = "Analiza zakończona";
}
function renderEngines() {
  const ordered = [...allEngines].sort((a,b) => {
    const rank = x => x.category==="malicious"?0:x.category==="suspicious"?1:x.category==="undetected"?2:3;
    return rank(a)-rank(b) || a.engine_name.localeCompare(b.engine_name);
  });
  const visible = showAll ? ordered : ordered.filter(x => ["malicious","suspicious"].includes(x.category));
  $("engineList").innerHTML = "";
  if (!visible.length) {
    $("engineList").innerHTML = '<p class="muted small">Brak wykryć do pokazania. Użyj „Pokaż wszystkie”, aby zobaczyć pełną listę silników.</p>';
  } else {
    visible.forEach(item => {
      const row = document.createElement("div"); row.className = "engine-row";
      const left = document.createElement("div");
      const name = document.createElement("div"); name.className = "engine-name"; name.textContent = item.engine_name || item.name;
      const detection = document.createElement("div"); detection.className = item.category==="malicious"||item.category==="suspicious" ? "engine-detection" : "engine-category";
      detection.textContent = item.result || (item.category==="undetected" ? "Brak werdyktu" : item.category==="harmless" ? "Niewykryto" : item.category || "Brak danych");
      left.append(name,detection);
      const badge = document.createElement("span"); badge.className = item.category==="malicious"?"red":item.category==="suspicious"?"orange":item.category==="harmless"?"green":"engine-category";
      badge.textContent = item.category==="malicious"?"MALICIOUS":item.category==="suspicious"?"SUSPICIOUS":item.category==="harmless"?"CLEAN":(item.category||"UNKNOWN").toUpperCase();
      row.append(left,badge); $("engineList").append(row);
    });
  }
  $("toggleEngines").textContent = showAll ? "Pokaż tylko wykrycia" : "Pokaż wszystkie";
}
$("toggleEngines").addEventListener("click", () => {showAll=!showAll;renderEngines();});
$("newScan").addEventListener("click", () => {clearFile();$("results").classList.add("hidden");$("progressPanel").classList.add("hidden");window.scrollTo({top:0,behavior:"smooth"});});
