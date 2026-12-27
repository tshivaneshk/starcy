//! DET-06: Native attack surface analyzer — maps JNI exports (`Java_*`) to Java
//! classes/methods and flags unsafe libc imports per shared library (`.so`).

use goblin::elf::Elf;
use serde::{Deserialize, Serialize};
use starcy_model::CallEdge;

/// Unsafe C library symbols flagged when imported by an Android `.so`.
pub const UNSAFE_LIBC_SYMBOLS: &[&str] = &[
    "strcpy", "strcat", "sprintf", "vsprintf", "gets", "system", "popen", "scanf",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JniExport {
    pub symbol: String,
    pub java_class: String,
    pub java_method: String,
    pub reachable_from_java: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NativeAttackSurface {
    pub lib_name: String,
    pub has_jni_onload: bool,
    pub jni_exports: Vec<JniExport>,
    pub unsafe_libc_imports: Vec<String>,
}

/// Converts a standard JNI exported symbol (`Java_com_example_Foo_bar`) into
/// `(java_class, java_method)` where `java_class` uses dotted notation.
pub fn demangle_jni_export(symbol: &str) -> Option<(String, String)> {
    let rest = symbol.strip_prefix("Java_")?;
    let base = rest.split("__").next().unwrap_or(rest);
    // Protect JNI-escaped underscores (`_1`) before splitting class from method.
    let protected = base.replace("_1", "\x00");
    let (cls_part, method_part) = protected.rsplit_once('_')?;
    if cls_part.is_empty() || method_part.is_empty() {
        return None;
    }
    let java_class = cls_part.replace('_', ".").replace('\x00', "_");
    let java_method = method_part.replace('\x00', "_");
    Some((java_class, java_method))
}

/// Analyzes raw ELF bytes for JNI exports, `JNI_OnLoad`, and unsafe libc imports,
/// linking exported methods against known Java `CallEdge`s for reachability.
pub fn analyze_native_surface_bytes(
    lib_name: &str,
    bytes: &[u8],
    call_graph: &[CallEdge],
) -> Option<NativeAttackSurface> {
    let elf = Elf::parse(bytes).ok()?;
    let mut exported_syms = Vec::new();
    for sym in &elf.dynsyms {
        if sym.st_shndx != 0 && sym.st_bind() != 0 {
            if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                if !name.is_empty() {
                    exported_syms.push(name.to_string());
                }
            }
        }
    }
    let mut imported_syms = Vec::new();
    for sym in &elf.dynsyms {
        if sym.st_shndx == 0 {
            if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                if !name.is_empty() {
                    imported_syms.push(name.to_string());
                }
            }
        }
    }
    Some(build_surface_from_symbols(
        lib_name,
        &exported_syms,
        &imported_syms,
        call_graph,
    ))
}

/// Builds a [`NativeAttackSurface`] directly from exported and imported symbol lists.
pub fn build_surface_from_symbols(
    lib_name: &str,
    exported_syms: &[String],
    imported_syms: &[String],
    call_graph: &[CallEdge],
) -> NativeAttackSurface {
    let mut has_jni_onload = false;
    let mut jni_exports = Vec::new();

    for sym in exported_syms {
        if sym == "JNI_OnLoad" {
            has_jni_onload = true;
            continue;
        }
        if let Some((java_class, java_method)) = demangle_jni_export(sym) {
            let smali_cls = format!("L{};", java_class.replace('.', "/"));
            let needle = format!("{smali_cls}->{java_method}(");
            let reachable_from_java = call_graph
                .iter()
                .any(|e| e.callee.contains(&needle) || e.caller.contains(&needle));
            jni_exports.push(JniExport {
                symbol: sym.clone(),
                java_class,
                java_method,
                reachable_from_java,
            });
        }
    }

    let mut unsafe_libc_imports: Vec<String> = imported_syms
        .iter()
        .filter(|s| UNSAFE_LIBC_SYMBOLS.contains(&s.as_str()))
        .cloned()
        .collect();
    unsafe_libc_imports.sort();
    unsafe_libc_imports.dedup();

    NativeAttackSurface {
        lib_name: lib_name.to_string(),
        has_jni_onload,
        jni_exports,
        unsafe_libc_imports,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demangles_jni_exports_and_handles_escaped_underscores() {
        assert_eq!(
            demangle_jni_export("Java_com_example_crypto_Native_decrypt"),
            Some((
                "com.example.crypto.Native".to_string(),
                "decrypt".to_string()
            ))
        );
        assert_eq!(
            demangle_jni_export("Java_com_example_my_1lib_Bridge_run_1fast"),
            Some((
                "com.example.my_lib.Bridge".to_string(),
                "run_fast".to_string()
            ))
        );
        assert_eq!(demangle_jni_export("not_a_jni_sym"), None);
    }

    #[test]
    fn flags_unsafe_libc_and_links_java_reachability() {
        let exports = vec![
            "JNI_OnLoad".to_string(),
            "Java_com_app_Crypto_decrypt".to_string(),
            "Java_com_app_Dead_unused".to_string(),
        ];
        let imports = vec![
            "malloc".to_string(),
            "strcpy".to_string(),
            "system".to_string(),
            "strcpy".to_string(),
        ];
        let cg = vec![CallEdge {
            caller: "Lcom/app/MainActivity;->onCreate()V".to_string(),
            callee: "Lcom/app/Crypto;->decrypt([B)[B".to_string(),
        }];
        let surface = build_surface_from_symbols("libapp.so", &exports, &imports, &cg);
        assert!(surface.has_jni_onload);
        assert_eq!(surface.unsafe_libc_imports, vec!["strcpy", "system"]);
        assert_eq!(surface.jni_exports.len(), 2);
        assert!(surface.jni_exports[0].reachable_from_java);
        assert!(!surface.jni_exports[1].reachable_from_java);
    }
}
