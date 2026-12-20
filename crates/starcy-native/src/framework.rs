//! Stage 1 framework, ABI, and packer/protector detection from extracted inventory.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use starcy_model::{FileInventoryEntry, FrameworkKind, PackerDetection};

/// First 4 bytes of a Hermes bytecode bundle (`assets/index.android.bundle`).
pub const HERMES_BYTECODE_MAGIC: [u8; 4] = [0xc6, 0x1f, 0xbc, 0x03];

/// Known native library signatures mapped to `(packer_name, kind)`.
const PACKER_LIB_SIGNATURES: &[(&str, &str, &str)] = &[
    ("libjiagu.so", "Qihoo 360 Jiagu", "packer"),
    ("libjiagu_a64.so", "Qihoo 360 Jiagu", "packer"),
    ("libjgdtc.so", "Qihoo 360 Jiagu", "packer"),
    ("libsecexe.so", "Bangcle / SecNeo", "packer"),
    ("libsecmain.so", "Bangcle / SecNeo", "packer"),
    ("libdexhelper.so", "Bangcle / SecNeo", "packer"),
    ("libtup.so", "Tencent Legu", "packer"),
    ("libshella.so", "Tencent Legu", "packer"),
    ("libprotectclass.so", "Baidu Protect", "packer"),
    ("libbaiduprotect.so", "Baidu Protect", "packer"),
    ("libmobisec.so", "Alibaba Security", "packer"),
    ("libsgmain.so", "Alibaba Security", "protector"),
    ("libnqshield.so", "NetQin Shield", "packer"),
    ("libkwscmm.so", "Kingsoft Protect", "packer"),
    ("libpairipcore.so", "Google PairIP", "protector"),
    ("libnesec.so", "NetEase YiDun", "packer"),
    ("libdexprotector.so", "DexProtector", "protector"),
    ("libapkprotect.so", "APKProtect", "packer"),
    ("libkonyjsvm.so", "Kony / Temenos", "protector"),
];

/// Returns true if the given byte slice starts with the Hermes bytecode magic header.
pub fn is_hermes_bytecode_header(bytes: &[u8]) -> bool {
    bytes.len() >= HERMES_BYTECODE_MAGIC.len() && bytes[..4] == HERMES_BYTECODE_MAGIC
}

/// Checks whether a file on disk starts with the Hermes bytecode magic bytes.
fn file_has_hermes_magic(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut header = [0u8; 4];
    file.read_exact(&mut header).is_ok() && is_hermes_bytecode_header(&header)
}

/// Extracts the filename component from a normalized forward-slash inventory path.
fn file_name_lower(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase()
}

/// Detects application frameworks/runtimes from the Stage 0 file inventory and optional
/// extracted directory (used to inspect `assets/index.android.bundle` for Hermes magic bytes).
pub fn detect_frameworks(
    inventory: &[FileInventoryEntry],
    extracted_dir: Option<&Path>,
) -> Vec<FrameworkKind> {
    let mut found = BTreeSet::new();
    let mut has_dex = false;
    let mut has_flutter = false;
    let mut has_hermes_lib = false;
    let mut has_jsc_lib = false;
    let mut has_rn_bundle = false;
    let mut rn_bundle_paths = Vec::new();
    let mut has_il2cpp = false;
    let mut has_unity_mono = false;
    let mut has_xamarin = false;
    let mut has_maui = false;
    let mut has_capacitor = false;
    let mut has_ionic = false;
    let mut has_cordova = false;

    for entry in inventory {
        if entry.is_dir {
            continue;
        }
        let lower = entry.path.to_ascii_lowercase();
        let name = file_name_lower(&lower);

        if name.ends_with(".dex") {
            has_dex = true;
        }

        // Flutter
        if name == "libflutter.so"
            || name == "libapp.so"
            || lower.starts_with("assets/flutter_assets/")
        {
            has_flutter = true;
        }

        // React Native (Hermes vs JSC)
        if name == "libhermes.so"
            || name == "libhermes_executor.so"
            || name.ends_with(".hbc")
            || lower.contains("hermes") && name.ends_with(".so")
        {
            has_hermes_lib = true;
        }
        if name == "libjsc.so" || name == "libjscexecutor.so" {
            has_jsc_lib = true;
        }
        if lower == "assets/index.android.bundle" || lower.ends_with("/index.android.bundle") {
            has_rn_bundle = true;
            rn_bundle_paths.push(entry.path.as_str());
        }

        // Unity (IL2CPP vs Mono)
        if name == "libil2cpp.so"
            || lower.ends_with("assets/bin/data/managed/metadata/global-metadata.dat")
        {
            has_il2cpp = true;
        }
        if name == "libmonobdwgc-2.0.so"
            || name == "libmono.so"
            || lower.ends_with("assets/bin/data/managed/assembly-csharp.dll")
        {
            has_unity_mono = true;
        }

        // Xamarin / .NET MAUI
        if name == "libmonodroid.so"
            || name == "libxamarin-app.so"
            || lower.starts_with("assemblies/") && name.ends_with(".dll")
        {
            has_xamarin = true;
        }
        if lower.contains("microsoft.maui") {
            has_maui = true;
        }

        // Cordova / Ionic / Capacitor
        if lower == "assets/capacitor.config.json"
            || lower.starts_with("assets/public/") && lower.contains("capacitor")
        {
            has_capacitor = true;
        }
        if (lower.starts_with("assets/www/") || lower.starts_with("assets/public/"))
            && lower.contains("ionic")
        {
            has_ionic = true;
        }
        if lower == "assets/www/cordova.js"
            || lower == "assets/public/cordova.js"
            || lower.ends_with("/cordova.js")
        {
            has_cordova = true;
        }
    }

    if has_flutter {
        found.insert(FrameworkKind::Flutter);
    }

    let mut is_hermes_bundle = false;
    if let Some(root) = extracted_dir {
        for rel in &rn_bundle_paths {
            if file_has_hermes_magic(&root.join(rel)) {
                is_hermes_bundle = true;
                break;
            }
        }
    }

    if has_hermes_lib || is_hermes_bundle {
        found.insert(FrameworkKind::ReactNativeHermes);
    } else if has_jsc_lib || has_rn_bundle {
        found.insert(FrameworkKind::ReactNativeJsc);
    }

    if has_il2cpp {
        found.insert(FrameworkKind::UnityIl2Cpp);
    } else if has_unity_mono {
        found.insert(FrameworkKind::UnityMono);
    }

    if has_maui {
        found.insert(FrameworkKind::DotNetMaui);
    } else if has_xamarin {
        found.insert(FrameworkKind::Xamarin);
    }

    if has_capacitor {
        found.insert(FrameworkKind::Capacitor);
    }
    if has_ionic {
        found.insert(FrameworkKind::Ionic);
    }
    if has_cordova {
        found.insert(FrameworkKind::Cordova);
    }

    if found.is_empty() {
        if has_dex {
            found.insert(FrameworkKind::JavaKotlin);
        } else {
            found.insert(FrameworkKind::Unknown);
        }
    }

    found.into_iter().collect()
}

/// Detects common Android packer/protector hints from the extracted file inventory.
pub fn detect_packers(
    inventory: &[FileInventoryEntry],
    _extracted_dir: Option<&Path>,
) -> Vec<PackerDetection> {
    let mut detections = Vec::new();
    let mut seen = BTreeSet::new();

    for entry in inventory {
        if entry.is_dir {
            continue;
        }
        let lower = entry.path.to_ascii_lowercase();
        let name = file_name_lower(&lower);

        for (sig_file, packer_name, kind) in PACKER_LIB_SIGNATURES {
            if name == *sig_file {
                let key = (entry.path.clone(), (*packer_name).to_string());
                if seen.insert(key) {
                    detections.push(PackerDetection {
                        file: entry.path.clone(),
                        kind: (*kind).to_string(),
                        name: (*packer_name).to_string(),
                        source: "starcy-native".to_string(),
                    });
                }
            }
        }

        // Prefix-based detection for versioned Tencent Legu libraries (libshella-*.so).
        if name.starts_with("libshella") && name.ends_with(".so") {
            let key = (entry.path.clone(), "Tencent Legu".to_string());
            if seen.insert(key) {
                detections.push(PackerDetection {
                    file: entry.path.clone(),
                    kind: "packer".to_string(),
                    name: "Tencent Legu".to_string(),
                    source: "starcy-native".to_string(),
                });
            }
        }
    }

    detections.sort_by(|a, b| a.file.cmp(&b.file).then_with(|| a.name.cmp(&b.name)));
    detections
}

/// Extracts sorted unique native ABIs discovered under `lib/<abi>/`.
pub fn detect_abis(inventory: &[FileInventoryEntry]) -> Vec<String> {
    let mut abis = BTreeSet::new();
    for entry in inventory {
        let lower = entry.path.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("lib/") {
            if let Some((abi, _)) = rest.split_once('/') {
                if !abi.is_empty() {
                    abis.insert(abi.to_string());
                }
            }
        }
    }
    abis.into_iter().collect()
}
