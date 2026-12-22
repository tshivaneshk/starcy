//! Pure-Rust ELF binary hardening (`checksec`) and metadata analysis via `goblin`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;

use goblin::elf::dynamic::{DF_1_NOW, DF_BIND_NOW, DF_TEXTREL, DT_BIND_NOW, DT_TEXTREL};
use goblin::elf::header::{EM_386, EM_AARCH64, EM_ARM, EM_MIPS, EM_RISCV, EM_X86_64, ET_DYN};
use goblin::elf::program_header::{PF_X, PT_GNU_RELRO, PT_GNU_STACK, PT_LOAD};
use goblin::elf::Elf;
use serde::{Deserialize, Serialize};
use starcy_model::{
    compute_finding_id, Category, ChecksecResult, Confidence, Evidence, Finding, FrameworkKind,
    NativeLibInfo, NativeLibRole, Reachability, Remediation, SbomComponent, Severity, Standards,
    SuppressedFinding,
};

use crate::error::NativeError;

/// Tool identifier stored in `Finding.sources` and `Evidence.tool`.
pub const CHECKSEC_TOOL_NAME: &str = "checksec";

/// Known suspicious imported symbol names worth surfacing in static triage.
const SUSPICIOUS_IMPORT_SYMBOLS: &[&str] = &[
    "system", "popen", "execve", "execl", "execlp", "execle", "execv", "execvp", "dlopen", "dlsym",
    "ptrace", "fork", "vfork", "mprotect",
];

/// Extracted embedded library version string discovered inside a native binary.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EmbeddedLibVersion {
    /// Library display name (e.g., `OpenSSL`, `libcurl`, `SQLite`).
    pub library: String,
    /// Detected version token (e.g., `3.0.12`).
    pub version: String,
    /// Raw matched snippet for evidence.
    pub raw_match: String,
}

/// Full result of analyzing a single ELF shared object or binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfAnalysis {
    /// Canonical native library metadata and `ChecksecResult`.
    pub lib_info: NativeLibInfo,
    /// True if `.debug_*` DWARF sections are present.
    pub has_debug_info: bool,
    /// Values of `DT_RPATH` entries.
    pub rpaths: Vec<String>,
    /// Values of `DT_RUNPATH` entries.
    pub runpaths: Vec<String>,
    /// Suspicious imported symbol names found in dynamic symbols.
    pub suspicious_imports: Vec<String>,
    /// Embedded third-party library version strings extracted from printable bytes.
    pub embedded_versions: Vec<EmbeddedLibVersion>,
}

/// Parses ELF bytes and produces hardening metadata, suspicious imports,
/// embedded library versions, and evidence-backed `Finding`s.
pub fn analyze_elf_bytes(
    bytes: &[u8],
    rel_path: &str,
) -> Result<(ElfAnalysis, Vec<Finding>), NativeError> {
    let norm_path = rel_path.replace('\\', "/");
    let elf = Elf::parse(bytes).map_err(|err| NativeError::ElfParse {
        path: norm_path.clone().into(),
        message: err.to_string(),
    })?;

    let (abi, name) = split_abi_and_name(&norm_path);
    let arch = elf_machine_name(elf.header.e_machine).to_string();
    let needed = elf.libraries.iter().map(|s| (*s).to_string()).collect();
    let soname = elf.soname.map(str::to_string);

    let checksec = compute_checksec(&elf);
    let page_size_16k_aligned = check_elf_page_size_16k(&elf);
    let has_debug_info = elf.section_headers.iter().any(|sh| {
        elf.shdr_strtab
            .get_at(sh.sh_name)
            .is_some_and(|n| n.starts_with(".debug_"))
    });

    let rpaths: Vec<String> = elf.rpaths.iter().map(|s| (*s).to_string()).collect();
    let runpaths: Vec<String> = elf.runpaths.iter().map(|s| (*s).to_string()).collect();
    let suspicious_imports = extract_suspicious_imports(&elf);
    let embedded_versions = extract_embedded_versions(bytes);

    let lib_info = NativeLibInfo {
        path: norm_path.clone(),
        abi,
        name,
        arch,
        size_bytes: bytes.len() as u64,
        needed,
        soname,
        checksec: Some(checksec.clone()),
        role: None,
        page_size_16k_aligned,
        zip_aligned_16k: None,
    };

    let analysis = ElfAnalysis {
        lib_info,
        has_debug_info,
        rpaths,
        runpaths,
        suspicious_imports,
        embedded_versions,
    };

    let findings = build_checksec_findings(&analysis);
    Ok((analysis, findings))
}

/// Required ELF `PT_LOAD` / zip alignment for Android 15+ 16 KB page-size devices.
pub const PAGE_SIZE_16K: u64 = 0x4000;

const DEFAULT_POLICY_TOML: &str = include_str!("../../../rules/starcy/policy.toml");
const DEFAULT_FLUTTER_VERSIONS_TOML: &str =
    include_str!("../../../rules/flutter_engine_versions.toml");

#[derive(Debug, Default, Deserialize)]
struct PolicyDoc {
    #[serde(default)]
    native: NativePolicy,
}

#[derive(Debug, Default, Deserialize)]
struct NativePolicy {
    #[serde(default)]
    third_party_libs: BTreeMap<String, String>,
    #[serde(default)]
    page_size_16k_target_sdk_medium: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
struct FlutterVersionsDoc {
    #[serde(default)]
    engine: FlutterEnginePolicy,
}

#[derive(Debug, Default, Deserialize)]
struct FlutterEnginePolicy {
    #[serde(default)]
    min_supported: String,
    #[serde(default)]
    note: String,
}

fn load_native_policy() -> &'static NativePolicy {
    static POLICY: OnceLock<NativePolicy> = OnceLock::new();
    POLICY.get_or_init(|| {
        toml::from_str::<PolicyDoc>(DEFAULT_POLICY_TOML)
            .map(|d| d.native)
            .unwrap_or_default()
    })
}

fn load_flutter_engine_policy() -> &'static FlutterEnginePolicy {
    static POLICY: OnceLock<FlutterEnginePolicy> = OnceLock::new();
    POLICY.get_or_init(|| {
        toml::from_str::<FlutterVersionsDoc>(DEFAULT_FLUTTER_VERSIONS_TOML)
            .map(|d| d.engine)
            .unwrap_or_default()
    })
}

fn check_elf_page_size_16k(elf: &Elf<'_>) -> Option<bool> {
    if !matches!(elf.header.e_machine, EM_AARCH64 | EM_X86_64) {
        return None;
    }
    let mut saw_load = false;
    let mut all_aligned = true;
    for ph in &elf.program_headers {
        if ph.p_type == PT_LOAD {
            saw_load = true;
            if ph.p_align < PAGE_SIZE_16K {
                all_aligned = false;
                break;
            }
        }
    }
    if saw_load {
        Some(all_aligned)
    } else {
        None
    }
}

/// Inspects an APK/ZIP archive to check whether uncompressed `.so` entries are
/// 16 KB aligned (`data_start() % 16384 == 0`).
pub fn check_apk_so_zip_alignment_16k(apk_path: &Path) -> BTreeMap<String, bool> {
    let mut result = BTreeMap::new();
    let Ok(file) = std::fs::File::open(apk_path) else {
        return result;
    };
    let Ok(mut archive) = zip::ZipArchive::new(file) else {
        return result;
    };
    for i in 0..archive.len() {
        let Ok(entry) = archive.by_index(i) else {
            continue;
        };
        let name = entry.name().replace('\\', "/");
        if !name.to_ascii_lowercase().ends_with(".so") {
            continue;
        }
        if entry.compression() == zip::CompressionMethod::Stored {
            let aligned = entry.data_start() % PAGE_SIZE_16K == 0;
            result.insert(name, aligned);
        }
    }
    result
}

/// Resolves the framework-aware [`NativeLibRole`] for a native library using
/// detected frameworks, `rules/starcy/policy.toml`, and optional SBOM metadata.
pub fn resolve_native_lib_role(
    lib: &NativeLibInfo,
    frameworks: &[FrameworkKind],
    sbom: &[SbomComponent],
) -> NativeLibRole {
    let name_lower = lib.name.to_ascii_lowercase();
    let has_flutter = frameworks.contains(&FrameworkKind::Flutter);
    let has_unity = frameworks.contains(&FrameworkKind::UnityIl2Cpp)
        || frameworks.contains(&FrameworkKind::UnityMono);
    let has_rn = frameworks.contains(&FrameworkKind::ReactNativeHermes)
        || frameworks.contains(&FrameworkKind::ReactNativeJsc);

    if name_lower == "libflutter.so" {
        return NativeLibRole::FlutterEngine;
    }
    if name_lower == "libapp.so" && (has_flutter || lib.needed.is_empty()) {
        return NativeLibRole::FlutterAotSnapshot;
    }
    if has_unity && (name_lower == "libil2cpp.so" || name_lower == "libunity.so") {
        return NativeLibRole::UnityIl2Cpp;
    }
    if has_rn
        && (name_lower == "libhermes.so"
            || name_lower == "libhermes_executor.so"
            || name_lower == "libreactnativejni.so")
    {
        return NativeLibRole::HermesBytecodeHost;
    }

    let policy = load_native_policy();
    if let Some((_, sdk_name)) = policy.third_party_libs.iter().find(|(pattern, _)| {
        let pat_lower = pattern.to_ascii_lowercase();
        name_lower == pat_lower || name_lower.starts_with(&pat_lower)
    }) {
        let sdk_lower = sdk_name.to_ascii_lowercase();
        let version = sbom
            .iter()
            .find(|c| {
                let cn = c.name.to_ascii_lowercase();
                cn.contains(&sdk_lower) || sdk_lower.contains(&cn)
            })
            .and_then(|c| c.version.clone());
        return NativeLibRole::ThirdPartySdk {
            name: sdk_name.clone(),
            version,
        };
    }

    NativeLibRole::FirstPartyJni
}

fn parse_semver_tuple(ver: &str) -> Option<(u32, u32, u32)> {
    let clean = ver.trim().trim_start_matches('v');
    let mut parts = clean.split(['.', '-', '+']);
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);
    let patch = parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);
    Some((major, minor, patch))
}

/// Evaluates native ELF analyses with framework-aware role rules, suppresses
/// irrelevant engine/AOT noise with explicit reasons, caps third-party SDK
/// severity at `Low`, groups first-party findings across ABIs, and flags
/// 16 KB page-size alignment failures.
pub fn build_framework_aware_native_findings(
    analyses: &[ElfAnalysis],
    frameworks: &[FrameworkKind],
    target_sdk: Option<u32>,
    sbom: &[SbomComponent],
) -> (Vec<Finding>, Vec<SuppressedFinding>) {
    let mut findings: Vec<Finding> = Vec::new();
    let mut suppressed: Vec<SuppressedFinding> = Vec::new();
    let mut emitted_flutter_aot_info = false;
    let mut emitted_flutter_engine_check = false;

    // Group hardening/16k findings by (rule_id, lib_name) so multi-ABI duplicates collapse into 1.
    type GroupedNative = BTreeMap<(String, String), (Vec<Finding>, Vec<String>, NativeLibRole)>;
    let mut grouped: GroupedNative = BTreeMap::new();

    let policy = load_native_policy();
    let page_size_medium_sdk = policy.page_size_16k_target_sdk_medium.unwrap_or(35);
    let page_size_sev = if target_sdk.unwrap_or(page_size_medium_sdk) >= page_size_medium_sdk {
        Severity::Medium
    } else {
        Severity::Low
    };

    for analysis in analyses {
        let role = analysis
            .lib_info
            .role
            .clone()
            .unwrap_or_else(|| resolve_native_lib_role(&analysis.lib_info, frameworks, sbom));

        let raw_findings = build_checksec_findings(analysis);
        let file = &analysis.lib_info.path;
        let lib_name = &analysis.lib_info.name;
        let abi = &analysis.lib_info.abi;

        match &role {
            NativeLibRole::FlutterAotSnapshot => {
                for f in raw_findings {
                    suppressed.push(SuppressedFinding {
                        rule_id: f.rule_id,
                        title: f.title,
                        original_severity: f.severity,
                        reason: "Dart AOT snapshot in ELF wrapper — C/C++ hardening flags N/A"
                            .to_string(),
                        applies_to: "native.hardening".to_string(),
                        location: Some(file.clone()),
                        source: Some(CHECKSEC_TOOL_NAME.to_string()),
                    });
                }
                if !emitted_flutter_aot_info {
                    emitted_flutter_aot_info = true;
                    let mut f = make_finding(
                        "native.flutter_aot_snapshot",
                        "Dart AOT snapshot (libapp.so) — hardening N/A; see Dart-level checks"
                            .to_string(),
                        Severity::Info,
                        Confidence::Confirmed,
                        "libapp.so is a Dart AOT snapshot packaged inside an ELF wrapper with no standard libc code; native RELRO/PIE/canary/FORTIFY verdicts are not applicable.".to_string(),
                        "Informational only. Security review should focus on Dart-level logic and network controls.",
                        file,
                        "Flutter Dart AOT snapshot detected".to_string(),
                        "flutter_aot_snapshot",
                        "Perform Dart-level static/dynamic review (e.g., Blutter or Frida SSL_CTX hooks) rather than C/C++ compiler flag hardening.",
                        "low",
                        &["MASVS-RESILIENCE-1"],
                        &[],
                    );
                    f.tags.push("flutter".to_string());
                    findings.push(f);
                }
            }
            NativeLibRole::FlutterEngine => {
                for f in raw_findings {
                    suppressed.push(SuppressedFinding {
                        rule_id: f.rule_id,
                        title: f.title,
                        original_severity: f.severity,
                        reason: "Flutter engine runtime binary — compiler flags and POSIX imports are expected".to_string(),
                        applies_to: "native.hardening".to_string(),
                        location: Some(file.clone()),
                        source: Some(CHECKSEC_TOOL_NAME.to_string()),
                    });
                }
                if !emitted_flutter_engine_check {
                    let engine_policy = load_flutter_engine_policy();
                    if let Some(min_ver) = parse_semver_tuple(&engine_policy.min_supported) {
                        for emb in &analysis.embedded_versions {
                            if emb.library.eq_ignore_ascii_case("flutter") {
                                if let Some(found_ver) = parse_semver_tuple(&emb.version) {
                                    if found_ver < min_ver {
                                        emitted_flutter_engine_check = true;
                                        findings.push(make_finding(
                                            "native.flutter_engine_outdated",
                                            format!(
                                                "Outdated Flutter engine version {} (min supported {})",
                                                emb.version, engine_policy.min_supported
                                            ),
                                            Severity::Low,
                                            Confidence::Medium,
                                            format!(
                                                "Detected Flutter engine {} in {file}, older than baseline {}.",
                                                emb.version, engine_policy.min_supported
                                            ),
                                            &engine_policy.note,
                                            file,
                                            emb.raw_match.clone(),
                                            "flutter_engine_version",
                                            "Upgrade Flutter SDK and rebuild the APK.",
                                            "medium",
                                            &["MASVS-PLATFORM-1"],
                                            &[],
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            NativeLibRole::UnityIl2Cpp | NativeLibRole::HermesBytecodeHost => {
                for f in raw_findings {
                    suppressed.push(SuppressedFinding {
                        rule_id: f.rule_id,
                        title: f.title,
                        original_severity: f.severity,
                        reason: "Framework runtime engine binary".to_string(),
                        applies_to: "native.hardening".to_string(),
                        location: Some(file.clone()),
                        source: Some(CHECKSEC_TOOL_NAME.to_string()),
                    });
                }
            }
            NativeLibRole::ThirdPartySdk { .. }
            | NativeLibRole::FirstPartyJni
            | NativeLibRole::Unknown => {
                for f in raw_findings {
                    let key = (f.rule_id.clone(), lib_name.clone());
                    let entry = grouped
                        .entry(key)
                        .or_insert_with(|| (Vec::new(), Vec::new(), role.clone()));
                    entry.0.push(f);
                    if !entry.1.contains(abi) {
                        entry.1.push(abi.clone());
                    }
                }

                let elf_unaligned = analysis.lib_info.page_size_16k_aligned == Some(false);
                let zip_unaligned = analysis.lib_info.zip_aligned_16k == Some(false);
                if elf_unaligned || zip_unaligned {
                    let reason = match (elf_unaligned, zip_unaligned) {
                        (true, true) => {
                            "PT_LOAD p_align < 0x4000 and APK zip entry not 16 KB aligned"
                        }
                        (true, false) => "PT_LOAD p_align < 0x4000",
                        (false, true) => "APK uncompressed .so entry not 16 KB aligned",
                        (false, false) => "",
                    };
                    let f = make_finding(
                        "native.page_size_16k",
                        format!("Not 16 KB page-size aligned: {lib_name}"),
                        page_size_sev,
                        Confidence::Confirmed,
                        format!("{file} failed Android 15+ 16 KB page-size alignment ({reason})."),
                        "Google Play requires 64-bit native libraries in apps targeting Android 15 (API 35+) to support 16 KB memory page sizes.",
                        file,
                        reason.to_string(),
                        "page_size_16k",
                        "Rebuild with Android NDK r28+ (or pass `-Wl,-z,max-page-size=16384`) and ensure AGP 8.5.1+ zip-aligns `.so` files.",
                        "medium",
                        &["MASVS-PLATFORM-1"],
                        &[],
                    );
                    let key = (f.rule_id.clone(), lib_name.clone());
                    let entry = grouped
                        .entry(key)
                        .or_insert_with(|| (Vec::new(), Vec::new(), role.clone()));
                    entry.0.push(f);
                    if !entry.1.contains(abi) {
                        entry.1.push(abi.clone());
                    }
                }
            }
        }
    }

    for ((rule_id, lib_name), (mut items, mut abis, role)) in grouped {
        abis.sort();
        let abi_list = abis.join(", ");
        let mut primary = items.remove(0);
        primary.id = compute_finding_id(&rule_id, &lib_name, None, &rule_id);
        primary.title = match &role {
            NativeLibRole::ThirdPartySdk { name, version } => {
                let ver_suffix = version
                    .as_deref()
                    .map(|v| format!(" {v}"))
                    .unwrap_or_default();
                let base = primary
                    .title
                    .split(" (")
                    .next()
                    .unwrap_or(&primary.title)
                    .to_string();
                if abis.len() > 1 {
                    format!("{base} [{name}{ver_suffix}] ({abi_list})")
                } else {
                    format!("{base} [{name}{ver_suffix}]")
                }
            }
            _ => {
                let base = primary
                    .title
                    .split(" (")
                    .next()
                    .unwrap_or(&primary.title)
                    .to_string();
                if abis.len() > 1 {
                    format!("{base} ({abi_list})")
                } else {
                    primary.title.clone()
                }
            }
        };

        if let NativeLibRole::ThirdPartySdk { name, .. } = &role {
            if primary.severity > Severity::Low {
                primary.severity = Severity::Low;
            }
            primary.remediation.summary = format!(
                "Report upstream to {name} maintainers or upgrade the SDK to a hardened release."
            );
            primary.tags.push("third_party_sdk".to_string());
        }

        for extra in items {
            for ev in extra.evidence {
                primary.occurrences.push(ev);
            }
        }
        findings.push(primary);
    }

    (findings, suppressed)
}

/// Maximum ELF file size read into memory by [`analyze_elf_file`] (64 MiB).
pub const MAX_ELF_BYTES: u64 = 64 * 1024 * 1024;

/// Reads an ELF file from disk (capped at [`MAX_ELF_BYTES`]) and analyzes it via [`analyze_elf_bytes`].
pub fn analyze_elf_file(
    path: &Path,
    rel_path: &str,
) -> Result<(ElfAnalysis, Vec<Finding>), NativeError> {
    analyze_elf_file_with_limit(path, rel_path, MAX_ELF_BYTES)
}

fn analyze_elf_file_with_limit(
    path: &Path,
    rel_path: &str,
    max_bytes: u64,
) -> Result<(ElfAnalysis, Vec<Finding>), NativeError> {
    use std::io::Read;

    let file = std::fs::File::open(path).map_err(|source| NativeError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let meta = file.metadata().map_err(|source| NativeError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.len() > max_bytes {
        return Err(NativeError::EntryTooLarge {
            entry: rel_path.to_string(),
            actual: meta.len(),
            limit: max_bytes,
        });
    }

    let mut bytes = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| NativeError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() as u64 > max_bytes {
        return Err(NativeError::EntryTooLarge {
            entry: rel_path.to_string(),
            actual: bytes.len() as u64,
            limit: max_bytes,
        });
    }

    analyze_elf_bytes(&bytes, rel_path)
}

/// Computes `ChecksecResult` flags directly from a parsed `goblin::elf::Elf`.
pub fn compute_checksec(elf: &Elf<'_>) -> ChecksecResult {
    let mut has_relro = false;
    let mut has_gnu_stack = false;
    let mut stack_executable = false;

    for ph in &elf.program_headers {
        match ph.p_type {
            PT_GNU_RELRO => has_relro = true,
            PT_GNU_STACK => {
                has_gnu_stack = true;
                stack_executable = (ph.p_flags & PF_X) != 0;
            }
            _ => {}
        }
    }

    let mut bind_now = false;
    let mut textrel = false;

    if let Some(dyn_sec) = &elf.dynamic {
        for entry in &dyn_sec.dyns {
            match entry.d_tag {
                DT_BIND_NOW => bind_now = true,
                DT_TEXTREL => textrel = true,
                _ => {}
            }
        }
        if (dyn_sec.info.flags & DF_BIND_NOW) != 0 || (dyn_sec.info.flags_1 & DF_1_NOW) != 0 {
            bind_now = true;
        }
        if (dyn_sec.info.flags & DF_TEXTREL) != 0 {
            textrel = true;
        }
    }

    let relro = if !has_relro {
        "none"
    } else if bind_now {
        "full"
    } else {
        "partial"
    }
    .to_string();

    let nx = has_gnu_stack && !stack_executable;
    let pie = elf.header.e_type == ET_DYN;

    let mut stack_canary = false;
    let mut fortify = false;

    for sym in elf.dynsyms.iter() {
        if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
            if is_canary_symbol(name) {
                stack_canary = true;
            } else if is_fortify_symbol(name) {
                fortify = true;
            }
        }
    }

    if !stack_canary || !fortify {
        for sym in elf.syms.iter() {
            if let Some(name) = elf.strtab.get_at(sym.st_name) {
                if is_canary_symbol(name) {
                    stack_canary = true;
                } else if is_fortify_symbol(name) {
                    fortify = true;
                }
            }
        }
    }

    let has_symtab_section = elf
        .section_headers
        .iter()
        .any(|sh| elf.shdr_strtab.get_at(sh.sh_name) == Some(".symtab"));
    let stripped = !has_symtab_section && elf.syms.is_empty();

    let rpath = !elf.rpaths.is_empty() || !elf.runpaths.is_empty();

    ChecksecResult {
        relro,
        nx,
        pie,
        stack_canary,
        fortify,
        stripped,
        rpath,
        textrel,
    }
}

fn is_canary_symbol(name: &str) -> bool {
    matches!(
        name,
        "__stack_chk_fail" | "__stack_chk_guard" | "__stack_chk_fail_local"
    )
}

fn is_fortify_symbol(name: &str) -> bool {
    name.ends_with("_chk") && !name.starts_with("__stack_chk")
}

fn extract_suspicious_imports(elf: &Elf<'_>) -> Vec<String> {
    let mut found = BTreeSet::new();
    for sym in elf.dynsyms.iter() {
        // Imported symbols have st_shndx == 0 (SHN_UNDEF).
        if sym.st_shndx != 0 {
            continue;
        }
        if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
            if SUSPICIOUS_IMPORT_SYMBOLS.contains(&name) {
                found.insert(name.to_string());
            }
        }
    }
    found.into_iter().collect()
}

fn split_abi_and_name(norm_path: &str) -> (String, String) {
    let parts: Vec<&str> = norm_path.split('/').collect();
    let name = parts.last().copied().unwrap_or(norm_path).to_string();
    let abi = parts
        .windows(2)
        .find(|w| w[0] == "lib")
        .map(|w| w[1].to_string())
        .unwrap_or_else(|| "unknown".to_string());
    (abi, name)
}

fn elf_machine_name(e_machine: u16) -> &'static str {
    match e_machine {
        EM_AARCH64 => "AArch64",
        EM_ARM => "ARM",
        EM_X86_64 => "x86_64",
        EM_386 => "x86",
        EM_MIPS => "MIPS",
        EM_RISCV => "RISC-V",
        _ => "Unknown",
    }
}

/// Scans printable ASCII runs in raw binary bytes for embedded library version
/// banners across OpenSSL, libcurl, SQLite, zlib, libpng, FFmpeg, and WebRTC.
pub fn extract_embedded_versions(bytes: &[u8]) -> Vec<EmbeddedLibVersion> {
    let mut results = BTreeSet::new();

    for run in PrintableAsciiRuns::new(bytes, 6) {
        if let Some(v) = extract_after_prefix(run, "OpenSSL ", true) {
            results.insert(EmbeddedLibVersion {
                library: "OpenSSL".to_string(),
                version: v.to_string(),
                raw_match: format!("OpenSSL {v}"),
            });
        }
        if let Some(v) = extract_after_prefix(run, "libcurl/", false) {
            results.insert(EmbeddedLibVersion {
                library: "libcurl".to_string(),
                version: v.to_string(),
                raw_match: format!("libcurl/{v}"),
            });
        }
        if let Some(v) = extract_after_prefix(run, "SQLite ", false) {
            results.insert(EmbeddedLibVersion {
                library: "SQLite".to_string(),
                version: v.to_string(),
                raw_match: format!("SQLite {v}"),
            });
        } else if let Some(v) = extract_after_prefix(run, "libsqlite3 ", false) {
            results.insert(EmbeddedLibVersion {
                library: "SQLite".to_string(),
                version: v.to_string(),
                raw_match: format!("libsqlite3 {v}"),
            });
        }
        for prefix in ["zlib ", "deflate ", "inflate "] {
            if let Some(v) = extract_after_prefix(run, prefix, false) {
                results.insert(EmbeddedLibVersion {
                    library: "zlib".to_string(),
                    version: v.to_string(),
                    raw_match: format!("{prefix}{v}"),
                });
            }
        }
        if let Some(v) = extract_after_prefix(run, "libpng version ", false) {
            results.insert(EmbeddedLibVersion {
                library: "libpng".to_string(),
                version: v.to_string(),
                raw_match: format!("libpng version {v}"),
            });
        }
        for prefix in [
            "FFmpeg version ",
            "ffmpeg version ",
            "libavcodec ",
            "libavformat ",
        ] {
            if let Some(v) = extract_after_prefix(run, prefix, false) {
                results.insert(EmbeddedLibVersion {
                    library: "FFmpeg".to_string(),
                    version: v.to_string(),
                    raw_match: format!("{prefix}{v}"),
                });
            }
        }
        if let Some(v) = extract_after_prefix(run, "WebRTC/", false) {
            results.insert(EmbeddedLibVersion {
                library: "WebRTC".to_string(),
                version: v.to_string(),
                raw_match: format!("WebRTC/{v}"),
            });
        }
    }

    results.into_iter().collect()
}

fn extract_after_prefix<'a>(
    haystack: &'a str,
    prefix: &str,
    allow_suffix_letter: bool,
) -> Option<&'a str> {
    let idx = haystack.find(prefix)?;
    let rest = &haystack[idx + prefix.len()..];
    let bytes = rest.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() {
        return None;
    }

    let mut end = 0;
    let mut dot_count = 0usize;
    while end < bytes.len() {
        let b = bytes[end];
        if b.is_ascii_digit() {
            end += 1;
        } else if b == b'.' {
            dot_count += 1;
            end += 1;
        } else if allow_suffix_letter && b.is_ascii_lowercase() && dot_count >= 1 {
            end += 1;
            break;
        } else {
            break;
        }
    }

    let candidate = rest[..end].trim_end_matches('.');
    if dot_count >= 1 && candidate.len() >= 3 {
        Some(candidate)
    } else {
        None
    }
}

struct PrintableAsciiRuns<'a> {
    bytes: &'a [u8],
    pos: usize,
    min_len: usize,
}

impl<'a> PrintableAsciiRuns<'a> {
    fn new(bytes: &'a [u8], min_len: usize) -> Self {
        Self {
            bytes,
            pos: 0,
            min_len,
        }
    }
}

impl<'a> Iterator for PrintableAsciiRuns<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        while self.pos < self.bytes.len() {
            while self.pos < self.bytes.len() && !is_printable_ascii(self.bytes[self.pos]) {
                self.pos += 1;
            }
            let start = self.pos;
            while self.pos < self.bytes.len() && is_printable_ascii(self.bytes[self.pos]) {
                self.pos += 1;
            }
            if self.pos - start >= self.min_len {
                if let Ok(s) = std::str::from_utf8(&self.bytes[start..self.pos]) {
                    return Some(s);
                }
            }
        }
        None
    }
}

fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

fn build_checksec_findings(analysis: &ElfAnalysis) -> Vec<Finding> {
    let mut findings = Vec::new();
    let Some(cs) = &analysis.lib_info.checksec else {
        return findings;
    };
    let file = &analysis.lib_info.path;
    let lib_name = &analysis.lib_info.name;
    let arch = &analysis.lib_info.arch;

    if !cs.nx {
        findings.push(make_finding(
            "native.no_nx",
            format!("Executable stack (no NX) in {lib_name} ({arch})"),
            Severity::High,
            Confidence::Confirmed,
            format!("{file} allows an executable stack (missing non-executable PT_GNU_STACK)."),
            "An attacker exploiting a memory corruption vulnerability can execute injected shellcode directly on the stack.",
            file,
            "PT_GNU_STACK has PF_X set or is missing".to_string(),
            "nx",
            "Recompile and link with `-Wl,-z,noexecstack` (default in modern Android NDK toolchains).",
            "low",
            &["MASVS-RESILIENCE-1", "MASVS-CODE-4"],
            &["CWE-119", "CWE-787"],
        ));
    }

    if !cs.pie {
        findings.push(make_finding(
            "native.no_pie",
            format!("Non-PIE binary in {lib_name} ({arch})"),
            Severity::High,
            Confidence::Confirmed,
            format!("{file} is not compiled as position-independent code (ELF type is not ET_DYN)."),
            "Fixed load addresses eliminate ASLR randomization, making ROP and code-reuse attacks significantly more reliable.",
            file,
            "ELF header e_type != ET_DYN".to_string(),
            "pie",
            "Compile with `-fPIE` / `-fPIC` and link with `-pie` or `-shared`.",
            "low",
            &["MASVS-RESILIENCE-1", "MASVS-CODE-4"],
            &["CWE-119"],
        ));
    }

    match cs.relro.as_str() {
        "none" => {
            findings.push(make_finding(
                "native.no_relro",
                format!("No RELRO protection in {lib_name} ({arch})"),
                Severity::Medium,
                Confidence::Confirmed,
                format!("{file} is linked without PT_GNU_RELRO."),
                "The GOT remains writable at runtime, enabling GOT overwrite attacks after an arbitrary write primitive.",
                file,
                "PT_GNU_RELRO absent".to_string(),
                "relro",
                "Link with `-Wl,-z,relro,-z,now` to enable Full RELRO.",
                "low",
                &["MASVS-CODE-4"],
                &["CWE-119"],
            ));
        }
        "partial" => {
            findings.push(make_finding(
                "native.partial_relro",
                format!("Partial RELRO only in {lib_name} ({arch})"),
                Severity::Low,
                Confidence::Confirmed,
                format!("{file} has PT_GNU_RELRO but lacks BIND_NOW lazy-binding hardening."),
                "Lazy-bound `.got.plt` entries remain writable at runtime, increasing exposure to GOT overwrite exploits.",
                file,
                "PT_GNU_RELRO present; DT_BIND_NOW / DF_1_NOW absent".to_string(),
                "relro_partial",
                "Link with `-Wl,-z,relro,-z,now` to upgrade to Full RELRO.",
                "low",
                &["MASVS-CODE-4"],
                &["CWE-119"],
            ));
        }
        _ => {}
    }

    if !cs.stack_canary {
        findings.push(make_finding(
            "native.no_canary",
            format!("Missing stack canary in {lib_name} ({arch})"),
            Severity::Medium,
            Confidence::High,
            format!("{file} does not reference `__stack_chk_fail` or `__stack_chk_guard`."),
            "Stack buffer overflows may overwrite return addresses without triggering a runtime abort.",
            file,
            "No __stack_chk_fail / __stack_chk_guard symbol found".to_string(),
            "canary",
            "Compile native code with `-fstack-protector-strong` or `-fstack-protector-all`.",
            "low",
            &["MASVS-CODE-4"],
            &["CWE-121"],
        ));
    }

    if cs.textrel {
        findings.push(make_finding(
            "native.textrel",
            format!("Text relocations (DT_TEXTREL) in {lib_name} ({arch})"),
            Severity::Medium,
            Confidence::Confirmed,
            format!("{file} declares DT_TEXTREL, requiring writable executable text segments during loading."),
            "Writable code pages weaken W^X guarantees and are rejected by modern Android dynamic linkers.",
            file,
            "DT_TEXTREL / DF_TEXTREL present in dynamic section".to_string(),
            "textrel",
            "Compile all object files with `-fPIC` and verify assembly routines use PC-relative addressing.",
            "medium",
            &["MASVS-CODE-4"],
            &["CWE-119"],
        ));
    }

    let mut all_rpaths: Vec<String> = Vec::new();
    all_rpaths.extend(analysis.rpaths.iter().cloned());
    all_rpaths.extend(analysis.runpaths.iter().cloned());
    if !all_rpaths.is_empty() {
        let snippet = format!("RPATH/RUNPATH: {}", all_rpaths.join(":"));
        let risky = all_rpaths.iter().any(|p| {
            p.is_empty()
                || p == "."
                || p.starts_with("./")
                || p.contains("..")
                || p.starts_with("/tmp")
                || p.starts_with("/data/local/tmp")
        });
        let severity = if risky {
            Severity::Medium
        } else {
            Severity::Low
        };
        findings.push(make_finding(
            "native.suspicious_rpath",
            format!("Custom RPATH/RUNPATH in {lib_name} ({arch})"),
            severity,
            Confidence::Confirmed,
            format!("{file} embeds custom runtime library search paths: {}.", all_rpaths.join(":")),
            "Insecure or relative RPATH/RUNPATH entries can allow untrusted shared library hijacking during loading.",
            file,
            snippet,
            "rpath",
            "Remove unnecessary `-Wl,-rpath` flags and rely on Android's default linker namespace.",
            "low",
            &["MASVS-PLATFORM-1", "MASVS-CODE-4"],
            &["CWE-426", "CWE-427"],
        ));
    }

    if !analysis.suspicious_imports.is_empty() {
        let joined = analysis.suspicious_imports.join(", ");
        findings.push(make_finding(
            "native.suspicious_imports",
            format!("Suspicious native imports in {lib_name}: {joined}"),
            Severity::Info,
            Confidence::Medium,
            format!("{file} imports potentially sensitive C/POSIX APIs: {joined}."),
            "Functions such as `system`, `popen`, `dlopen`, or `ptrace` can enable command execution, dynamic code loading, or anti-debugging if exposed to untrusted input.",
            file,
            format!("Imported dynamic symbols: {joined}"),
            "suspicious_imports",
            "Verify every call site enforces strict input validation, avoids shell invocation, and restricts dynamic library loading to trusted app paths.",
            "medium",
            &["MASVS-CODE-4"],
            &["CWE-78", "CWE-427"],
        ));
    }

    findings
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    rule_id: &str,
    title: String,
    severity: Severity,
    confidence: Confidence,
    summary: String,
    impact: &str,
    file: &str,
    snippet: String,
    normalized_key: &str,
    remediation_summary: &str,
    effort: &str,
    masvs: &[&str],
    cwe: &[&str],
) -> Finding {
    let id = compute_finding_id(rule_id, file, None, normalized_key);
    Finding {
        id,
        rule_id: rule_id.to_string(),
        title,
        category: Category::Native,
        severity,
        confidence,
        summary,
        impact: impact.to_string(),
        evidence: vec![Evidence {
            file: file.to_string(),
            line_range: None,
            snippet,
            tool: CHECKSEC_TOOL_NAME.to_string(),
            jadx_link: None,
            symbol: Some(normalized_key.to_string()),
        }],
        remediation: Remediation {
            summary: remediation_summary.to_string(),
            severity_justification: format!("{severity:?} binary hardening posture finding."),
            code_fix: None,
            effort: effort.to_string(),
            references: Vec::new(),
        },
        standards: Standards {
            masvs: masvs.iter().map(|s| (*s).to_string()).collect(),
            mastg: Vec::new(),
            cwe: cwe.iter().map(|s| (*s).to_string()).collect(),
            cvss_score: None,
            cvss_vector: None,
        },
        cves: Vec::new(),
        reachability: Reachability::default(),
        sources: vec![CHECKSEC_TOOL_NAME.to_string()],
        tags: vec!["native".to_string(), "checksec".to_string()],
        occurrences: Vec::new(),
        origin: Default::default(),
        origin_reason: String::new(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Builds a minimal valid 64-bit little-endian ELF binary for testing.
    fn build_synthetic_elf(hardened: bool, extra_bytes: &[u8]) -> Vec<u8> {
        // Layout:
        // 0x000..0x040: ELF64 header (64 bytes)
        // 0x040..0x0E8: Program headers (3 entries * 56 bytes = 168 bytes)
        // 0x100..0x180: .dynstr string table (128 bytes)
        // 0x180..0x1F8: .dynsym table (5 entries * 24 bytes = 120 bytes)
        // 0x200..0x290: .dynamic section (9 entries * 16 bytes = 144 bytes)
        // 0x2A0..0x300: extra printable bytes (version strings)
        const EHDR_SIZE: usize = 64;
        const PHENT_SIZE: usize = 56;
        const PHNUM: usize = 4; // PT_LOAD, PT_DYNAMIC, PT_GNU_STACK, PT_GNU_RELRO (or PT_NULL)
        const DYNSTR_OFF: usize = 0x140;
        const DYNSYM_OFF: usize = 0x1C0;
        const HASH_OFF: usize = 0x220;
        const DYNAMIC_OFF: usize = 0x240;
        const EXTRA_OFF: usize = 0x300;
        let total = EXTRA_OFF + extra_bytes.len().max(64);
        let mut buf = vec![0u8; total];

        // Minimal SysV DT_HASH table: nbucket=1, nchain=3 (dynsym count = 3)
        let hash_words: [u32; 6] = [1, 3, 0, 0, 0, 0];
        for (i, w) in hash_words.iter().enumerate() {
            let off = HASH_OFF + i * 4;
            buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }

        // Strings in .dynstr
        let mut dynstr = Vec::new();
        dynstr.push(0); // offset 0 = ""
        let off_canary = dynstr.len() as u32;
        if hardened {
            dynstr.extend_from_slice(b"__stack_chk_fail\0");
        } else {
            dynstr.extend_from_slice(b"system\0");
        }
        let off_fortify = dynstr.len() as u32;
        if hardened {
            dynstr.extend_from_slice(b"__memcpy_chk\0");
        } else {
            dynstr.extend_from_slice(b"popen\0");
        }
        let off_needed = dynstr.len() as u32;
        dynstr.extend_from_slice(b"libc.so\0");
        let off_rpath = dynstr.len() as u32;
        if !hardened {
            dynstr.extend_from_slice(b"/tmp/untrusted\0");
        } else {
            dynstr.extend_from_slice(b"\0");
        }
        buf[DYNSTR_OFF..DYNSTR_OFF + dynstr.len()].copy_from_slice(&dynstr);

        // .dynsym (3 entries: NULL + 2 symbols)
        let write_sym = |b: &mut [u8], idx: usize, st_name: u32| {
            let off = DYNSYM_OFF + idx * 24;
            b[off..off + 4].copy_from_slice(&st_name.to_le_bytes());
            b[off + 4] = 0x12; // STB_GLOBAL | STT_FUNC
                               // st_shndx = 0 (SHN_UNDEF) -> imported
        };
        write_sym(&mut buf, 1, off_canary);
        write_sym(&mut buf, 2, off_fortify);

        // .dynamic entries (16 bytes each: i64 tag, u64 val)
        let mut dyn_entries: Vec<(i64, u64)> = vec![
            (1 /* DT_NEEDED */, off_needed as u64),
            (4 /* DT_HASH */, HASH_OFF as u64),
            (5 /* DT_STRTAB */, DYNSTR_OFF as u64),
            (10 /* DT_STRSZ */, dynstr.len() as u64),
            (6 /* DT_SYMTAB */, DYNSYM_OFF as u64),
            (11 /* DT_SYMENT */, 24),
        ];
        if hardened {
            dyn_entries.push((24 /* DT_BIND_NOW */, 1));
        } else {
            dyn_entries.push((15 /* DT_RPATH */, off_rpath as u64));
            dyn_entries.push((22 /* DT_TEXTREL */, 0));
        }
        dyn_entries.push((0 /* DT_NULL */, 0));
        let dyn_size = (dyn_entries.len() * 16) as u64;
        for (i, (tag, val)) in dyn_entries.iter().enumerate() {
            let off = DYNAMIC_OFF + i * 16;
            buf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
            buf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
        }

        // ELF64 header
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        let e_type: u16 = if hardened {
            3 /* ET_DYN */
        } else {
            2 /* ET_EXEC */
        };
        buf[16..18].copy_from_slice(&e_type.to_le_bytes());
        buf[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        buf[32..40].copy_from_slice(&(EHDR_SIZE as u64).to_le_bytes()); // e_phoff
        buf[52..54].copy_from_slice(&(EHDR_SIZE as u16).to_le_bytes()); // e_ehsize
        buf[54..56].copy_from_slice(&(PHENT_SIZE as u16).to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&(PHNUM as u16).to_le_bytes()); // e_phnum

        // Program headers
        let write_ph = |b: &mut [u8],
                        idx: usize,
                        p_type: u32,
                        p_flags: u32,
                        p_offset: u64,
                        p_vaddr: u64,
                        p_filesz: u64,
                        p_memsz: u64| {
            let off = EHDR_SIZE + idx * PHENT_SIZE;
            b[off..off + 4].copy_from_slice(&p_type.to_le_bytes());
            b[off + 4..off + 8].copy_from_slice(&p_flags.to_le_bytes());
            b[off + 8..off + 16].copy_from_slice(&p_offset.to_le_bytes());
            b[off + 16..off + 24].copy_from_slice(&p_vaddr.to_le_bytes());
            b[off + 24..off + 32].copy_from_slice(&p_vaddr.to_le_bytes());
            b[off + 32..off + 40].copy_from_slice(&p_filesz.to_le_bytes());
            b[off + 40..off + 48].copy_from_slice(&p_memsz.to_le_bytes());
            b[off + 48..off + 56].copy_from_slice(&16u64.to_le_bytes());
        };

        // 0: PT_LOAD covering the entire file so virtual addresses == file offsets
        write_ph(&mut buf, 0, 1, 5, 0, 0, total as u64, total as u64);
        // 1: PT_DYNAMIC
        write_ph(
            &mut buf,
            1,
            2,
            6,
            DYNAMIC_OFF as u64,
            DYNAMIC_OFF as u64,
            dyn_size,
            dyn_size,
        );
        // 2: PT_GNU_STACK
        let stack_flags = if hardened {
            6 /* RW */
        } else {
            7 /* RWX */
        };
        write_ph(&mut buf, 2, PT_GNU_STACK, stack_flags, 0, 0, 0, 0);
        // 3: PT_GNU_RELRO (only if hardened)
        if hardened {
            write_ph(
                &mut buf,
                3,
                PT_GNU_RELRO,
                4,
                DYNAMIC_OFF as u64,
                DYNAMIC_OFF as u64,
                dyn_size,
                dyn_size,
            );
        } else {
            // PT_NULL
            write_ph(&mut buf, 3, 0, 0, 0, 0, 0, 0);
        }

        // Extra payload
        if !extra_bytes.is_empty() {
            buf[EXTRA_OFF..EXTRA_OFF + extra_bytes.len()].copy_from_slice(extra_bytes);
        }

        buf
    }

    #[test]
    fn hardened_elf_reports_all_protections_and_no_hardening_findings() {
        let extra = b"OpenSSL 3.0.12\0libcurl/8.4.0\0deflate 1.2.13\0libpng version 1.6.40\0WebRTC/114.0.5735\0";
        let bytes = build_synthetic_elf(true, extra);
        let (analysis, findings) =
            analyze_elf_bytes(&bytes, "lib/arm64-v8a/libsecure.so").expect("valid elf");

        assert_eq!(analysis.lib_info.abi, "arm64-v8a");
        assert_eq!(analysis.lib_info.name, "libsecure.so");
        assert_eq!(analysis.lib_info.arch, "AArch64");

        let cs = analysis.lib_info.checksec.expect("checksec present");
        assert_eq!(cs.relro, "full");
        assert!(cs.nx);
        assert!(cs.pie);
        assert!(cs.stack_canary);
        assert!(cs.fortify);
        assert!(cs.stripped);
        assert!(!cs.rpath);
        assert!(!cs.textrel);
        assert!(
            findings.is_empty(),
            "expected no findings, got {findings:?}"
        );

        let libs: Vec<&str> = analysis
            .embedded_versions
            .iter()
            .map(|v| v.library.as_str())
            .collect();
        assert!(libs.contains(&"OpenSSL"));
        assert!(libs.contains(&"libcurl"));
        assert!(libs.contains(&"zlib"));
        assert!(libs.contains(&"libpng"));
        assert!(libs.contains(&"WebRTC"));
    }

    #[test]
    fn unhardened_elf_emits_expected_findings_and_suspicious_imports() {
        let extra = b"SQLite 3.42.0\0FFmpeg version 6.0.1\0";
        let bytes = build_synthetic_elf(false, extra);
        let (analysis, findings) =
            analyze_elf_bytes(&bytes, "lib/arm64-v8a/libweak.so").expect("valid elf");

        let cs = analysis.lib_info.checksec.expect("checksec present");
        assert_eq!(cs.relro, "none");
        assert!(!cs.nx);
        assert!(!cs.pie);
        assert!(!cs.stack_canary);
        assert!(!cs.fortify);
        assert!(cs.rpath);
        assert!(cs.textrel);

        assert_eq!(analysis.suspicious_imports, vec!["popen", "system"]);
        assert!(analysis.rpaths.contains(&"/tmp/untrusted".to_string()));

        let rule_ids: BTreeSet<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        for expected in [
            "native.no_nx",
            "native.no_pie",
            "native.no_relro",
            "native.no_canary",
            "native.textrel",
            "native.suspicious_rpath",
            "native.suspicious_imports",
        ] {
            assert!(
                rule_ids.contains(expected),
                "missing rule {expected} in {rule_ids:?}"
            );
        }
    }

    #[test]
    fn invalid_elf_returns_error() {
        let err = analyze_elf_bytes(b"not an elf file", "lib/arm64-v8a/bad.so").unwrap_err();
        assert!(matches!(err, NativeError::ElfParse { .. }));
    }

    #[test]
    fn oversized_elf_file_is_rejected() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("huge.so");
        std::fs::write(&path, vec![0u8; 64]).expect("write file");
        let err = analyze_elf_file_with_limit(&path, "lib/arm64-v8a/huge.so", 32).unwrap_err();
        assert!(matches!(
            err,
            NativeError::EntryTooLarge {
                actual: 64,
                limit: 32,
                ..
            }
        ));
    }

    #[test]
    fn flutter_aot_and_engine_suppress_hardening_noise_wp2() {
        let app_bytes = build_synthetic_elf(false, b"");
        let (mut app_analysis, _) =
            analyze_elf_bytes(&app_bytes, "lib/arm64-v8a/libapp.so").expect("valid elf");
        app_analysis.lib_info.needed.clear();

        let (engine_analysis, _) =
            analyze_elf_bytes(&app_bytes, "lib/arm64-v8a/libflutter.so").expect("valid elf");

        let (findings, suppressed) = build_framework_aware_native_findings(
            &[app_analysis, engine_analysis],
            &[FrameworkKind::Flutter],
            Some(34),
            &[],
        );

        assert_eq!(
            findings.len(),
            1,
            "only 1 Info finding expected: {findings:?}"
        );
        assert_eq!(findings[0].rule_id, "native.flutter_aot_snapshot");
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(!suppressed.is_empty());
        assert!(suppressed
            .iter()
            .all(|s| s.applies_to == "native.hardening" && !s.reason.is_empty()));
    }

    #[test]
    fn java_jni_groups_missing_canary_across_abis_wp2() {
        let bytes = build_synthetic_elf(false, b"");
        let (mut a64, _) =
            analyze_elf_bytes(&bytes, "lib/arm64-v8a/libcrypto_jni.so").expect("valid elf");
        let (mut v7a, _) =
            analyze_elf_bytes(&bytes, "lib/armeabi-v7a/libcrypto_jni.so").expect("valid elf");
        a64.lib_info.abi = "arm64-v8a".to_string();
        v7a.lib_info.abi = "armeabi-v7a".to_string();
        a64.lib_info.page_size_16k_aligned = Some(true);
        v7a.lib_info.page_size_16k_aligned = None;

        let (findings, _suppressed) = build_framework_aware_native_findings(
            &[a64, v7a],
            &[FrameworkKind::JavaKotlin],
            Some(34),
            &[],
        );
        let canary: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule_id == "native.no_canary")
            .collect();
        assert_eq!(canary.len(), 1, "must group across ABIs");
        assert!(canary[0].title.contains("arm64-v8a"));
        assert!(canary[0].title.contains("armeabi-v7a"));
        assert_eq!(canary[0].occurrences.len(), 1);
    }

    #[test]
    fn third_party_sdk_caps_severity_at_low_wp2() {
        let bytes = build_synthetic_elf(false, b"");
        let (mut analysis, _) =
            analyze_elf_bytes(&bytes, "lib/arm64-v8a/libdatastore_shared_counter.so")
                .expect("valid elf");
        analysis.lib_info.page_size_16k_aligned = Some(true);

        let (findings, _) = build_framework_aware_native_findings(
            &[analysis],
            &[FrameworkKind::Flutter],
            Some(34),
            &[],
        );
        assert!(!findings.is_empty());
        assert!(findings.iter().all(|f| f.severity <= Severity::Low));
        assert!(findings
            .iter()
            .any(|f| f.title.contains("AndroidX DataStore")));
        assert!(findings
            .iter()
            .all(|f| f.remediation.summary.contains("Report upstream")));
    }

    #[test]
    fn page_size_16k_alignment_check_wp2() {
        // build_synthetic_elf sets PT_LOAD p_align = 16 (< 0x4000) -> unaligned.
        let unaligned = build_synthetic_elf(true, b"");
        let (a_bad, _) =
            analyze_elf_bytes(&unaligned, "lib/arm64-v8a/libcustom.so").expect("valid elf");
        assert_eq!(a_bad.lib_info.page_size_16k_aligned, Some(false));

        let (findings_bad, _) = build_framework_aware_native_findings(
            &[a_bad],
            &[FrameworkKind::JavaKotlin],
            Some(35),
            &[],
        );
        let ps: Vec<&Finding> = findings_bad
            .iter()
            .filter(|f| f.rule_id == "native.page_size_16k")
            .collect();
        assert_eq!(ps.len(), 1);
        assert_eq!(ps[0].severity, Severity::Medium);

        // Patch PT_LOAD (index 0) p_align at offset EHDR_SIZE(64) + 48 = 112 to 0x4000.
        let mut aligned = build_synthetic_elf(true, b"");
        aligned[112..120].copy_from_slice(&PAGE_SIZE_16K.to_le_bytes());
        let (a_ok, _) =
            analyze_elf_bytes(&aligned, "lib/arm64-v8a/libcustom.so").expect("valid elf");
        assert_eq!(a_ok.lib_info.page_size_16k_aligned, Some(true));

        let (findings_ok, _) = build_framework_aware_native_findings(
            &[a_ok],
            &[FrameworkKind::JavaKotlin],
            Some(35),
            &[],
        );
        assert!(findings_ok
            .iter()
            .all(|f| f.rule_id != "native.page_size_16k"));
    }
}
