//! Gate 2 bulgularını sahibine göre sınıflandırır ve SECURITY.md'deki zeroize kapsam tablosunu
//! döküm sonuçlarından üretir. Platformdan bağımsız saf kod.
//!
//! Sınırlar: süreç içi yığında (heap) bir baytın hangi kitaplığa ait olduğu dökümden çıkarılamaz.
//! SQLCipher ve ONNX Runtime uygulama sürecinin yığınını paylaşır; oradaki bulgular "uygulama
//! yığını" satırında sayılır. Modül adı yalnızca imaj (`image`) bölgelerindeki bulgular için kesindir.

use crate::scan::{Enc, Part};
use std::collections::BTreeMap;

/// Dökümü alınan sürecin rolü.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    App,
    UiaWorker,
    WebView2,
    Other,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Role::App => "APP",
            Role::UiaWorker => "UIA_ISCI",
            Role::WebView2 => "WEBVIEW2",
            Role::Other => "DIGER",
        }
    }
}

/// Bir bulgunun sahibi.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Owner {
    /// Uygulama sürecinin özel belleği (yığın ve süreç içi kitaplıklar).
    AppHeap,
    /// Uygulama sürecinin thread yığıtları.
    AppStack,
    /// DB anahtarı ya da SQLCipher HMAC anahtarı (K1 dışında her biçim).
    KeyMaterial,
    /// DbKey'in yalnızca son 12 baytı, ham bayt olarak (OS RNG kalıntısı, kabul edilmiş risk).
    K1RngTail,
    UiaWorker,
    WebView2,
    OtherProcess,
    /// Yüklü bir modülün imajı (veri bölümü dahil); modül adı minidump modül listesinden.
    Module(String),
    /// `mapped` / `unknown`: oturum genelinde paylaşılan bölümler (masaüstü yığını gibi).
    OsShared,
}

pub fn is_key_secret(id: &str) -> bool {
    id.starts_with("db-key") || id.starts_with("hmac-key")
}

fn is_owned_region(region: &str) -> bool {
    region.starts_with("private") || region.starts_with("stack")
}

/// `gate2-app`'in sınıf sırasıyla uyumludur: K1 ve anahtar materyali rolden önce gelir.
pub fn attribute(
    role: Role,
    region: &str,
    module: Option<&str>,
    secret_id: &str,
    enc: Enc,
    part: Part,
) -> Owner {
    if region == "image" {
        return Owner::Module(module.unwrap_or("?").to_string());
    }
    if !is_owned_region(region) {
        return Owner::OsShared;
    }
    if secret_id == "db-key" && enc == Enc::Raw && part == Part::Tail {
        return Owner::K1RngTail;
    }
    if is_key_secret(secret_id) {
        return Owner::KeyMaterial;
    }
    match role {
        Role::UiaWorker => Owner::UiaWorker,
        Role::WebView2 => Owner::WebView2,
        Role::Other => Owner::OtherProcess,
        Role::App if region.starts_with("stack") => Owner::AppStack,
        Role::App => Owner::AppHeap,
    }
}

/// Tek bir eşleşme grubu (aynı evre, süreç, sahip ve sır için sayım).
#[derive(Debug, Clone)]
pub struct Finding {
    pub stage: String,
    pub role: Role,
    pub process: String,
    pub owner: Owner,
    pub secret_id: String,
    pub count: usize,
}

/// UIA işçisinin canlı penceresi (ham metnin işçide bulunduğu süre), ms.
#[derive(Debug, Clone, Copy)]
pub struct LiveWindow {
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub samples: usize,
    /// Ölçüm hata ayıklama (debug) derlemesiyle yapıldıysa süreler release'ten uzundur.
    pub debug_build: bool,
}

/// `gate2-uia-latency --live-only` çıktısındaki `LIVE_WINDOW p50_ms=.. p95_ms=.. n=..` satırını okur.
pub fn parse_live_window(output: &str, debug_build: bool) -> Option<LiveWindow> {
    let line = output.lines().find(|l| l.starts_with("LIVE_WINDOW "))?;
    let field = |key: &str| {
        line.split_whitespace()
            .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
    };
    let w = LiveWindow {
        p50_ms: field("p50_ms")?.parse().ok()?,
        p95_ms: field("p95_ms")?.parse().ok()?,
        samples: field("n")?.parse().ok()?,
        debug_build,
    };
    (w.samples > 0).then_some(w)
}

#[derive(Debug, Clone, Default)]
pub struct TableInput {
    pub version: String,
    pub date: String,
    pub findings: Vec<Finding>,
    /// Rol başına alınan döküm sayısı.
    pub dumps: BTreeMap<Role, usize>,
    pub uia_live: Option<LiveWindow>,
    /// Kendi exe adımız; imajında bulgu varsa ayrıca işaretlenir.
    pub own_image: String,
}

impl TableInput {
    pub fn count(&self, owner: &Owner) -> usize {
        self.findings
            .iter()
            .filter(|f| &f.owner == owner)
            .map(|f| f.count)
            .sum()
    }

    fn modules(&self) -> BTreeMap<String, usize> {
        let mut m = BTreeMap::new();
        for f in &self.findings {
            if let Owner::Module(name) = &f.owner {
                *m.entry(name.clone()).or_insert(0) += f.count;
            }
        }
        m
    }

    fn dumps(&self, role: Role) -> usize {
        self.dumps.get(&role).copied().unwrap_or(0)
    }
}

fn zero_status(n: usize, dumps: usize, what: &str) -> String {
    if dumps == 0 {
        format!("❌ Ölçülmedi ({what} dökümü alınmadı)")
    } else if n == 0 {
        format!("✅ Gate 2: 0 bulgu ({dumps} {what} dökümü)")
    } else {
        format!("❌ Gate 2: {n} bulgu ({dumps} {what} dökümü)")
    }
}

/// Zeroize kapsam tablosunu Markdown olarak üretir.
pub fn zeroize_table(t: &TableInput) -> String {
    let app = t.dumps(Role::App);
    let workers = t.dumps(Role::UiaWorker);
    let webviews = t.dumps(Role::WebView2);
    let modules = t.modules();
    let own_image_hits = modules
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(&t.own_image))
        .map(|(_, c)| *c)
        .sum::<usize>();
    let onnx_hits = modules
        .iter()
        .filter(|(n, _)| n.to_ascii_lowercase().contains("onnxruntime"))
        .map(|(_, c)| *c)
        .sum::<usize>();
    let foreign_modules: Vec<String> = modules
        .iter()
        .filter(|(n, _)| {
            !n.eq_ignore_ascii_case(&t.own_image) && !n.to_ascii_lowercase().contains("onnxruntime")
        })
        .map(|(n, c)| format!("`{n}` ×{c}"))
        .collect();

    let mut heap = zero_status(t.count(&Owner::AppHeap), app, "uygulama");
    if own_image_hits > 0 {
        heap.push_str(&format!(
            " · ❌ `{}` imajında {own_image_hits} bulgu",
            t.own_image
        ));
    }
    let mut uia = zero_status(t.count(&Owner::UiaWorker), workers, "işçi");
    match t.uia_live {
        Some(w) => uia.push_str(&format!(
            " · ⚠️ işçi canlıyken metin o süreçte: okuma başına p50 {:.0} ms, p95 {:.0} ms (n={}{})",
            w.p50_ms,
            w.p95_ms,
            w.samples,
            if w.debug_build { ", debug derleme" } else { "" }
        )),
        None => uia.push_str(" · ⚠️ canlı pencere bu koşuda ölçülmedi"),
    }
    let k1 = t.count(&Owner::K1RngTail);
    let k1_status = if app == 0 {
        "❌ Ölçülmedi".to_string()
    } else if k1 == 0 {
        "✅ Gate 2: bu koşuda 0 (kabul edilmiş risk, koşudan koşuya değişir)".to_string()
    } else {
        format!("⚠️ Gate 2: {k1} (ayrık sınıf, kabul edilmiş risk)")
    };
    let onnx_status = if onnx_hits == 0 {
        "✅ ONNX Runtime imajında 0 · ➖ yığın tamponları uygulama yığınından ayrılamaz (1. satırda sayılır)"
            .to_string()
    } else {
        format!("❌ ONNX Runtime imajında {onnx_hits} bulgu")
    };
    let shared = t.count(&Owner::OsShared);
    let shared_status = if foreign_modules.is_empty() {
        format!("➖ Belgelenmiş sınır: paylaşılan bölümlerde {shared} eşleşme")
    } else {
        format!(
            "➖ Belgelenmiş sınır: paylaşılan bölümlerde {shared} eşleşme; modül imajlarında {}",
            foreign_modules.join(", ")
        )
    };

    let rows: Vec<[String; 4]> = vec![
        [
            "Uygulamanın kendi yığın tamponları (başlık, süreç adı, UIA gövdesi, pano metni, guard gölge metinleri, süreç içi kitaplıklar)".into(),
            "Evet".into(),
            "`Drop`'ta `zeroize`, `Zeroizing` sarmalayıcıları".into(),
            heap,
        ],
        [
            "Uygulamanın thread yığıtları (guard yığın kalıntıları dahil)".into(),
            "Dolaylı".into(),
            "Her paketten sonra 192 KiB yığın silme".into(),
            zero_status(t.count(&Owner::AppStack), app, "uygulama"),
        ],
        [
            "`UIAutomationCore.dll` iç kopyaları".into(),
            "Hayır".into(),
            "Okuma tek kullanımlık işçi süreçte; süreç ölünce çekirdek sayfaları sıfırlar".into(),
            uia,
        ],
        [
            "Pano: Windows'un ve kaynak uygulamanın kopyası".into(),
            "Hayır".into(),
            "Kendi okuma kopyamız silinir (1. satırda sayılır); pano içeriği kullanıcıya aittir".into(),
            "➖ OS kopyası kapsam dışı".into(),
        ],
        [
            "WebView2 (arayüz) süreçleri".into(),
            "Hayır".into(),
            "Arayüze yalnızca maskeli sonuç DTO'ları gider".into(),
            zero_status(t.count(&Owner::WebView2), webviews, "WebView2"),
        ],
        [
            "SQLCipher anahtarı ve HMAC anahtarı (her biçim, K1 hariç)".into(),
            "SQLCipher'ın kendi silmesi".into(),
            "`PRAGMA cipher_memory_security = ON`".into(),
            zero_status(t.count(&Owner::KeyMaterial), app + workers + webviews, "süreç"),
        ],
        [
            "ONNX Runtime (gömme modeli)".into(),
            "Hayır".into(),
            "Modele yalnızca maskelenmiş metin gider".into(),
            onnx_status,
        ],
        [
            "DbKey'in OS rastgele sayı üreteci tamponundaki kalıntısı (K1)".into(),
            "Hayır".into(),
            "Kabul edilmiş risk".into(),
            k1_status,
        ],
        [
            "Windows masaüstü yığını ve diğer paylaşılan bölümler".into(),
            "Hayır".into(),
            "İşletim sistemi davranışı, tüm GUI süreçlerinde paylaşılır".into(),
            shared_status,
        ],
        [
            "Pagefile, hazırda bekletme dosyası, çekirdek tamponları".into(),
            "Hayır".into(),
            "Tam disk şifrelemesi (BitLocker) önerilir".into(),
            "❌ Ölçülmedi (MiniDump yalnızca kullanıcı kipi belleği görür)".into(),
        ],
    ];

    let mut out = String::new();
    out.push_str(&format!(
        "<!-- gate2-app tarafından üretildi: {} · {} · döküm: uygulama {app}, UIA işçisi {workers}, WebView2 {webviews} -->\n",
        t.version, t.date
    ));
    out.push_str(&format!(
        "| Bellek bölgesi | `zeroize` ulaşır mı | Koruma | Doğrulama durumu ({}) |\n|---|---|---|---|\n",
        t.version
    ));
    for r in rows {
        out.push_str(&format!("| {} | {} | {} | {} |\n", r[0], r[1], r[2], r[3]));
    }
    out
}

/// Sahip başına özet satırları (konsol çıktısı için).
pub fn owner_summary(findings: &[Finding]) -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    for f in findings {
        let key = match &f.owner {
            Owner::Module(n) => format!("Module({n})"),
            o => format!("{o:?}"),
        };
        *m.entry(key).or_insert(0) += f.count;
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attribution_follows_region_then_key_then_role() {
        let a =
            |role, region, module, id, enc, part| attribute(role, region, module, id, enc, part);
        assert_eq!(
            a(
                Role::App,
                "image",
                Some("UIAutomationCore.dll"),
                "stripe",
                Enc::Utf16Le,
                Part::Full
            ),
            Owner::Module("UIAutomationCore.dll".into())
        );
        assert_eq!(
            a(
                Role::App,
                "mapped",
                None,
                "stripe",
                Enc::Utf16Le,
                Part::Full
            ),
            Owner::OsShared
        );
        assert_eq!(
            a(Role::App, "unknown", None, "stripe", Enc::Utf8, Part::Full),
            Owner::OsShared
        );
        assert_eq!(
            a(
                Role::App,
                "private(heap/other)",
                None,
                "db-key",
                Enc::Raw,
                Part::Tail
            ),
            Owner::K1RngTail
        );
        assert_eq!(
            a(
                Role::App,
                "private(heap/other)",
                None,
                "db-key",
                Enc::Raw,
                Part::Full
            ),
            Owner::KeyMaterial
        );
        assert_eq!(
            a(
                Role::WebView2,
                "private(heap/other)",
                None,
                "hmac-key",
                Enc::Raw,
                Part::Full
            ),
            Owner::KeyMaterial
        );
        assert_eq!(
            a(
                Role::UiaWorker,
                "private(heap/other)",
                None,
                "stripe",
                Enc::Utf16Le,
                Part::Full
            ),
            Owner::UiaWorker
        );
        assert_eq!(
            a(
                Role::WebView2,
                "stack(tid=4)",
                None,
                "stripe",
                Enc::Utf16Le,
                Part::Mid
            ),
            Owner::WebView2
        );
        assert_eq!(
            a(
                Role::App,
                "stack(tid=4)",
                None,
                "stripe",
                Enc::Utf16Le,
                Part::Full
            ),
            Owner::AppStack
        );
        assert_eq!(
            a(
                Role::App,
                "private(heap/other)",
                None,
                "stripe",
                Enc::Utf8,
                Part::Full
            ),
            Owner::AppHeap
        );
        assert_eq!(
            a(
                Role::Other,
                "private(heap/other)",
                None,
                "stripe",
                Enc::Utf8,
                Part::Full
            ),
            Owner::OtherProcess
        );
    }

    fn finding(role: Role, owner: Owner, count: usize) -> Finding {
        Finding {
            stage: "bosta".into(),
            role,
            process: "x.exe:1".into(),
            owner,
            secret_id: "stripe".into(),
            count,
        }
    }

    fn input(findings: Vec<Finding>) -> TableInput {
        TableInput {
            version: "v0.1.2".into(),
            date: "2026-12-01".into(),
            findings,
            dumps: [(Role::App, 5), (Role::UiaWorker, 9), (Role::WebView2, 27)]
                .into_iter()
                .collect(),
            uia_live: None,
            own_image: "synapse-mind.exe".into(),
        }
    }

    #[test]
    fn clean_run_marks_measured_rows_green_and_keeps_static_limits() {
        let md = zeroize_table(&input(vec![finding(Role::App, Owner::OsShared, 3)]));
        assert_eq!(md.lines().filter(|l| l.starts_with("| ")).count(), 11);
        assert!(md.contains("✅ Gate 2: 0 bulgu (5 uygulama dökümü)"));
        assert!(md.contains("✅ Gate 2: 0 bulgu (9 işçi dökümü)"));
        assert!(md.contains("✅ Gate 2: 0 bulgu (27 WebView2 dökümü)"));
        assert!(md.contains("paylaşılan bölümlerde 3 eşleşme"));
        assert!(md.contains("canlı pencere bu koşuda ölçülmedi"));
        assert!(md.contains("❌ Ölçülmedi (MiniDump"));
    }

    #[test]
    fn findings_and_module_hits_are_reported_per_row() {
        let mut t = input(vec![
            finding(Role::WebView2, Owner::WebView2, 2),
            finding(Role::App, Owner::K1RngTail, 1),
            finding(Role::App, Owner::Module("synapse-mind.exe".into()), 1),
            finding(Role::App, Owner::Module("onnxruntime.dll".into()), 4),
            finding(Role::App, Owner::Module("comctl32.dll".into()), 2),
        ]);
        t.uia_live = Some(LiveWindow {
            p50_ms: 31.4,
            p95_ms: 44.6,
            samples: 60,
            debug_build: false,
        });
        let md = zeroize_table(&t);
        assert!(md.contains("❌ Gate 2: 2 bulgu (27 WebView2 dökümü)"));
        assert!(md.contains("⚠️ Gate 2: 1 (ayrık sınıf"));
        assert!(md.contains("❌ `synapse-mind.exe` imajında 1 bulgu"));
        assert!(md.contains("❌ ONNX Runtime imajında 4 bulgu"));
        assert!(md.contains("`comctl32.dll` ×2"));
        assert!(md.contains("p50 31 ms, p95 45 ms (n=60)"));
    }

    #[test]
    fn live_window_line_is_parsed_and_rejects_garbage() {
        let out = "hedef pencere
LIVE_WINDOW p50_ms=31.42 p95_ms=44.61 n=40 text_len=812
";
        let w = parse_live_window(out, true).expect("parsed");
        assert_eq!(
            (w.p50_ms, w.p95_ms, w.samples, w.debug_build),
            (31.42, 44.61, 40, true)
        );
        assert!(parse_live_window("LIVE_WINDOW olculemedi", false).is_none());
        assert!(parse_live_window("LIVE_WINDOW p50_ms=1 p95_ms=2 n=0", false).is_none());
        assert!(parse_live_window("", false).is_none());
    }

    #[test]
    fn missing_dumps_are_not_reported_as_clean() {
        let mut t = input(vec![]);
        t.dumps.remove(&Role::UiaWorker);
        let md = zeroize_table(&t);
        assert!(md.contains("❌ Ölçülmedi (işçi dökümü alınmadı)"));
    }
}
