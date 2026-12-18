import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

export interface EdgeDto {
  source_event_id: number;
  target_event_id: number;
  relationship: string;
  time_delta_seconds: number;
}

export interface HitDto {
  event_id: number;
  timestamp_ms: number;
  score: number;
  summary_snippet: string;
  matched_app: string;
  causality_chain: EdgeDto[];
}

export type EmbedderStateKind = "not_downloaded" | "downloading" | "ready" | "failed";

export interface EmbedderStatusDto {
  state: EmbedderStateKind;
  bytes: number | null;
  total: number | null;
  progress_pct: number | null;
  message: string | null;
}

export type AgentModeKind = "off" | "single_shot" | "warm5m";

export interface AgentResponseDto {
  answer: string;
  tool_used: string | null;
  sources: HitDto[];
  elapsed_ms: number;
  mode: AgentModeKind;
}

const DEBOUNCE_MS = 150;
const SEARCH_LIMIT = 12;

const searchInput = document.getElementById("search-input") as HTMLInputElement;
const resultsContainer = document.getElementById("results-container") as HTMLElement;
const statusText = document.getElementById("status-text") as HTMLElement;
const demoBadge = document.getElementById("demo-badge") as HTMLElement;
const openPanelBtn = document.getElementById("open-panel-btn") as HTMLButtonElement;
const modeSearchBtn = document.getElementById("mode-search-btn") as HTMLButtonElement;
const modeAgentBtn = document.getElementById("mode-agent-btn") as HTMLButtonElement;
const embedderStrip = document.getElementById("embedder-strip") as HTMLElement;
const embedderStripText = document.getElementById("embedder-strip-text") as HTMLElement;
const embedderStripPct = document.getElementById("embedder-strip-pct") as HTMLElement;
const embedderStripTrack = document.getElementById("embedder-strip-track") as HTMLElement;
const embedderStripFill = document.getElementById("embedder-strip-fill") as HTMLElement;

function applyEmbedderStatus(status: EmbedderStatusDto): void {
  if (status.state === "ready") {
    embedderStrip.classList.add("hidden");
    embedderStrip.removeAttribute("data-state");
    return;
  }

  embedderStrip.classList.remove("hidden");
  embedderStrip.setAttribute("data-state", status.state);

  if (status.state === "failed") {
    embedderStripText.textContent =
      status.message ?? "Anlamsal arama kapalı, kelime araması çalışıyor";
    embedderStripPct.classList.add("hidden");
    embedderStripTrack.classList.add("hidden");
    embedderStripTrack.classList.remove("indeterminate");
    embedderStripTrack.removeAttribute("aria-valuenow");
    return;
  }

  embedderStripText.textContent =
    status.state === "downloading"
      ? "Anlamsal arama modeli indiriliyor · kelime araması aktif"
      : "Anlamsal arama modeli hazırlanıyor · kelime araması aktif";
  embedderStripTrack.classList.remove("hidden");

  if (status.progress_pct !== null) {
    const clamped = Math.max(0, Math.min(100, status.progress_pct));
    embedderStripTrack.classList.remove("indeterminate");
    embedderStripTrack.setAttribute("aria-valuenow", String(clamped));
    embedderStripFill.style.width = `${clamped}%`;
    embedderStripPct.textContent = `%${clamped}`;
    embedderStripPct.classList.remove("hidden");
  } else {
    embedderStripTrack.classList.add("indeterminate");
    embedderStripTrack.removeAttribute("aria-valuenow");
    embedderStripFill.style.width = "";
    embedderStripPct.classList.add("hidden");
  }
}

let debounceTimer: number | undefined;
let activeRequestSeq = 0;
let selectedIndex = -1;
let currentHits: HitDto[] = [];
let agentModeActive = false;

function setAgentModeActive(active: boolean): void {
  agentModeActive = active;
  modeSearchBtn.classList.toggle("active", !active);
  modeSearchBtn.setAttribute("aria-pressed", String(!active));
  modeAgentBtn.classList.toggle("active", active);
  modeAgentBtn.setAttribute("aria-pressed", String(active));

  if (active) {
    searchInput.placeholder = "0xStoa'ya sor... (Enter ile gönder, ör. dün baktığım uçak bileti)";
    statusText.textContent = "0xStoa modu · sormak için Enter'a basın";
    if (searchInput.value.trim().length === 0) {
      renderEmpty("0xStoa yerel ajanına doğal dilde sorun · Enter ile gönderin");
    }
  } else {
    searchInput.placeholder = "Hafızada ara... (ör. sqlite-vec, build.rs, terminal)";
    if (searchInput.value.trim().length > 0) {
      void runSearch(searchInput.value);
    } else {
      renderEmpty("Aramak için yazmaya başlayın · Alt+Space ile aç/kapat");
      statusText.textContent = "Hazır";
    }
  }
  searchInput.focus();
}

function renderAgentResponse(res: AgentResponseDto): void {
  resultsContainer.replaceChildren();
  currentHits = res.sources;
  selectedIndex = res.sources.length > 0 ? 0 : -1;

  const card = document.createElement("article");
  card.className = "agent-answer-card";

  const head = document.createElement("div");
  head.className = "agent-answer-head";

  const title = document.createElement("span");
  title.className = "agent-title";
  title.textContent = res.tool_used ? `0xStoa-2B · ${res.tool_used}` : "0xStoa-2B";

  const meta = document.createElement("span");
  meta.className = "agent-meta";
  meta.textContent = `${(res.elapsed_ms / 1000).toFixed(2)} sn`;

  head.append(title, meta);

  const body = document.createElement("p");
  body.className = "agent-answer-body";
  body.textContent = res.answer;

  card.append(head, body);
  resultsContainer.appendChild(card);

  if (res.sources.length > 0) {
    const label = document.createElement("div");
    label.className = "agent-sources-label";
    label.textContent = `Dayanak kayıtlar (${res.sources.length})`;
    resultsContainer.appendChild(label);

    res.sources.forEach((hit, index) => {
      const item = document.createElement("div");
      item.className = index === selectedIndex ? "result-item selected" : "result-item";
      item.setAttribute("role", "option");
      item.setAttribute("aria-selected", String(index === selectedIndex));

      const topRow = document.createElement("div");
      topRow.className = "result-top";
      const appBadge = document.createElement("span");
      appBadge.className = "app-badge";
      appBadge.textContent = hit.matched_app;
      const timeSpan = document.createElement("span");
      timeSpan.className = "timestamp";
      timeSpan.textContent = `#${hit.event_id} · ${formatTimestamp(hit.timestamp_ms)}`;
      topRow.append(appBadge, timeSpan);

      const snippet = document.createElement("div");
      snippet.className = "snippet";
      snippet.textContent = hit.summary_snippet;

      item.append(topRow, snippet);
      item.addEventListener("mouseenter", () => {
        selectedIndex = index;
        updateSelectionVisuals();
      });
      resultsContainer.appendChild(item);
    });
  }

  statusText.textContent = `0xStoa yanıtladı · ${(res.elapsed_ms / 1000).toFixed(2)} sn`;
}

async function runAgentQuery(rawQuery: string): Promise<void> {
  const query = rawQuery.trim();
  if (!query) {
    return;
  }
  const seq = ++activeRequestSeq;
  currentHits = [];
  selectedIndex = -1;
  renderEmpty("0xStoa-2B hafızayı sorguluyor… (ilk açılışta model yüklenir)");
  statusText.textContent = "0xStoa çalışıyor…";

  try {
    const res = await invoke<AgentResponseDto>("ask_agent", { query });
    if (seq !== activeRequestSeq) {
      return;
    }
    renderAgentResponse(res);
  } catch (err) {
    if (seq !== activeRequestSeq) {
      return;
    }
    resultsContainer.replaceChildren();
    const card = document.createElement("article");
    card.className = "agent-answer-card agent-error";
    const body = document.createElement("p");
    body.className = "agent-answer-body";
    body.textContent = typeof err === "string" ? err : "0xStoa yanıt üretemedi.";
    card.appendChild(body);
    resultsContainer.appendChild(card);
    statusText.textContent = "0xStoa hatası";
  }
}

function formatTimestamp(tsMs: number): string {
  const date = new Date(tsMs);
  if (Number.isNaN(date.getTime())) {
    return String(tsMs);
  }
  const clock = date.toLocaleTimeString("tr-TR", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
  const diffSec = Math.max(0, Math.floor((Date.now() - tsMs) / 1000));
  if (diffSec < 60) {
    return `${clock} · ${diffSec}sn önce`;
  }
  if (diffSec < 3600) {
    return `${clock} · ${Math.floor(diffSec / 60)}dk önce`;
  }
  if (diffSec < 86400) {
    return `${clock} · ${Math.floor(diffSec / 3600)}sa önce`;
  }
  const day = date.toLocaleDateString("tr-TR");
  return `${day} ${clock}`;
}

function renderEmpty(message: string): void {
  resultsContainer.replaceChildren();
  const empty = document.createElement("div");
  empty.className = "empty-state";
  empty.textContent = message;
  resultsContainer.appendChild(empty);
}

function updateSelectionVisuals(): void {
  const cards = resultsContainer.querySelectorAll<HTMLElement>(".hit-card");
  cards.forEach((card, index) => {
    const isSelected = index === selectedIndex;
    card.classList.toggle("selected", isSelected);
    card.setAttribute("aria-selected", String(isSelected));
    if (isSelected) {
      card.scrollIntoView({ block: "nearest" });
    }
  });
}

function renderHits(hits: HitDto[]): void {
  currentHits = hits;
  selectedIndex = hits.length > 0 ? 0 : -1;

  if (hits.length === 0) {
    renderEmpty("Eşleşen kayıt bulunamadı.");
    return;
  }

  const fragment = document.createDocumentFragment();
  hits.forEach((hit, index) => {
    const card = document.createElement("article");
    card.className = index === 0 ? "hit-card selected" : "hit-card";
    card.setAttribute("role", "option");
    card.setAttribute("aria-selected", String(index === 0));

    const meta = document.createElement("div");
    meta.className = "hit-meta";

    const app = document.createElement("span");
    app.className = "hit-app";
    app.textContent = hit.matched_app;

    const time = document.createElement("span");
    time.className = "hit-time";
    time.textContent = formatTimestamp(hit.timestamp_ms);

    const score = document.createElement("span");
    score.className = "hit-score";
    score.textContent = `#${hit.event_id} · ${hit.score.toFixed(2)}`;

    meta.append(app, time, score);

    const snippet = document.createElement("p");
    snippet.className = "hit-snippet";
    snippet.textContent = hit.summary_snippet;

    card.append(meta, snippet);

    if (hit.causality_chain.length > 0) {
      const chainRow = document.createElement("div");
      chainRow.className = "hit-chain";
      for (const edge of hit.causality_chain) {
        const chip = document.createElement("span");
        chip.className = "chain-chip";
        chip.textContent = `#${edge.source_event_id} → ${edge.relationship} (+${edge.time_delta_seconds}s) → #${edge.target_event_id}`;
        chainRow.appendChild(chip);
      }
      card.appendChild(chainRow);
    }

    card.addEventListener("mouseenter", () => {
      selectedIndex = index;
      updateSelectionVisuals();
    });

    fragment.appendChild(card);
  });

  resultsContainer.replaceChildren(fragment);
}

async function runSearch(rawQuery: string): Promise<void> {
  const query = rawQuery.trim();
  const requestSeq = ++activeRequestSeq;

  if (query.length === 0) {
    currentHits = [];
    selectedIndex = -1;
    renderEmpty("Aramak için yazmaya başlayın · Alt+Space ile aç/kapat");
    statusText.textContent = "Hazır";
    return;
  }

  statusText.textContent = "Aranıyor...";
  try {
    const hits = await invoke<HitDto[]>("search", {
      request: { query, k: SEARCH_LIMIT },
    });
    if (requestSeq !== activeRequestSeq) {
      return;
    }
    renderHits(hits);
    statusText.textContent = `${hits.length} sonuç`;
  } catch {
    if (requestSeq !== activeRequestSeq) {
      return;
    }
    currentHits = [];
    selectedIndex = -1;
    renderEmpty("Arama sırasında bir hata oluştu.");
    statusText.textContent = "Arama hatası";
  }
}

function scheduleSearch(): void {
  if (agentModeActive) {
    return;
  }
  if (debounceTimer !== undefined) {
    window.clearTimeout(debounceTimer);
  }
  const snapshot = searchInput.value;
  debounceTimer = window.setTimeout(() => {
    debounceTimer = undefined;
    void runSearch(snapshot);
  }, DEBOUNCE_MS);
}

async function hideOverlay(): Promise<void> {
  try {
    await invoke("hide_overlay");
  } catch {
    // Ignore outside Tauri runtime.
  }
}

async function openMemoryPanel(): Promise<void> {
  try {
    await invoke("open_memory_panel");
  } catch {
    // Ignore outside Tauri runtime.
  }
}

openPanelBtn.addEventListener("click", () => {
  void openMemoryPanel();
});

modeSearchBtn.addEventListener("click", () => {
  setAgentModeActive(false);
});

modeAgentBtn.addEventListener("click", () => {
  setAgentModeActive(true);
});

searchInput.addEventListener("input", scheduleSearch);

window.addEventListener("keydown", (event: KeyboardEvent) => {
  if (event.ctrlKey && event.key.toLowerCase() === "j") {
    event.preventDefault();
    setAgentModeActive(!agentModeActive);
    return;
  }

  if (event.ctrlKey && event.key.toLowerCase() === "m") {
    event.preventDefault();
    void openMemoryPanel();
    return;
  }

  if (event.key === "Enter" && agentModeActive) {
    event.preventDefault();
    void runAgentQuery(searchInput.value);
    return;
  }

  if (event.key === "Escape") {
    event.preventDefault();
    void hideOverlay();
    return;
  }

  if (currentHits.length === 0) {
    return;
  }

  if (event.key === "ArrowDown") {
    event.preventDefault();
    selectedIndex = (selectedIndex + 1) % currentHits.length;
    updateSelectionVisuals();
  } else if (event.key === "ArrowUp") {
    event.preventDefault();
    selectedIndex = (selectedIndex - 1 + currentHits.length) % currentHits.length;
    updateSelectionVisuals();
  }
});

async function bootstrap(): Promise<void> {
  searchInput.focus();

  if (import.meta.env.DEV) {
    const params = new URLSearchParams(window.location.search);
    const embedPreview = params.get("embed");
    if (embedPreview === "downloading") {
      applyEmbedderStatus({
        state: "downloading",
        bytes: 41_600_000,
        total: 67_100_000,
        progress_pct: 62,
        message: null,
      });
    } else if (embedPreview === "failed") {
      applyEmbedderStatus({
        state: "failed",
        bytes: null,
        total: null,
        progress_pct: null,
        message: "Anlamsal arama kapalı, kelime araması çalışıyor",
      });
    }
  }

  try {
    const demo = await invoke<boolean>("is_demo_mode");
    demoBadge.classList.toggle("hidden", !demo);
  } catch {
    // Ignore outside Tauri runtime.
  }

  try {
    const status = await invoke<EmbedderStatusDto>("get_embedder_status");
    applyEmbedderStatus(status);
  } catch {
    // Ignore outside Tauri runtime.
  }

  try {
    await listen<EmbedderStatusDto>("embedder://status", (event) => {
      applyEmbedderStatus(event.payload);
    });
    await listen("overlay://focus", () => {
      searchInput.focus();
      searchInput.select();
    });
    await listen<string>("overlay://prefill", (event) => {
      const query = typeof event.payload === "string" ? event.payload.trim() : "";
      searchInput.value = query;
      searchInput.focus();
      searchInput.select();
      if (query.length > 0) {
        void runSearch(query);
      }
    });
  } catch {
    // Ignore outside Tauri runtime.
  }
}

void bootstrap();
