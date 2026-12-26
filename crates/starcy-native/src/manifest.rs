//! Stage 1 native `AndroidManifest.xml` parser supporting binary AXML and plain XML.

use std::fs;
use std::path::Path;

use quick_xml::events::Event;
use quick_xml::Reader;

use starcy_model::{
    compute_finding_id, sort_components, sort_findings, AppMetadata, Category, CodeSnippetFix,
    Component, ComponentKind, Confidence, DeepLink, Evidence, Finding, IntentFilter, LineRange,
    PermissionDecl, Remediation, Severity, Standards,
};

use crate::error::NativeError;

const MANIFEST_FILE: &str = "AndroidManifest.xml";
const TOOL_ID: &str = "starcy-native";

// Android binary XML (AXML) chunk types.
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
const RES_XML_CDATA_TYPE: u16 = 0x0104;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;

// String pool flags.
const UTF8_FLAG: u32 = 0x0000_0100;

// Typed resource value types used in AXML attributes.
const TYPE_REFERENCE: u8 = 0x01;
const TYPE_STRING: u8 = 0x03;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;

// Safety caps for hostile binary manifests.
const MAX_STRING_POOL_COUNT: usize = 200_000;
const MAX_ATTR_COUNT: usize = 1_024;
const MAX_DEPTH: usize = 256;
const MAX_EVENTS: usize = 100_000;

/// Parsed manifest output combining extracted metadata and manifest security findings.
#[derive(Debug, Clone)]
pub struct ParsedManifest {
    /// Structured metadata extracted from `AndroidManifest.xml`.
    pub metadata: AppMetadata,
    /// Deterministic manifest security findings with evidence and remediation.
    pub findings: Vec<Finding>,
}

/// Normalized XML event emitted by both the AXML decoder and plain XML parser.
#[derive(Debug, Clone)]
enum ManifestEvent {
    StartElement {
        name: String,
        attrs: Vec<(String, String)>,
        line: Option<u32>,
    },
    EndElement {
        name: String,
    },
    Text(String),
}

/// Returns true if `bytes` looks like an Android binary XML (AXML) document.
pub fn is_axml(bytes: &[u8]) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    let chunk_type = u16::from_le_bytes([bytes[0], bytes[1]]);
    let header_size = u16::from_le_bytes([bytes[2], bytes[3]]);
    chunk_type == RES_XML_TYPE && header_size >= 8
}

/// Reads and parses an `AndroidManifest.xml` file (binary AXML or plain XML).
pub fn parse_manifest_file(path: &Path) -> Result<ParsedManifest, NativeError> {
    let bytes = fs::read(path).map_err(|source| NativeError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_manifest_bytes(&bytes)
}

/// Parses `AndroidManifest.xml` bytes (auto-detecting binary AXML vs. plain XML).
pub fn parse_manifest_bytes(bytes: &[u8]) -> Result<ParsedManifest, NativeError> {
    let events = if is_axml(bytes) {
        decode_axml_events(bytes)?
    } else {
        decode_plain_xml_events(bytes)?
    };
    Ok(extract_metadata_and_findings(&events))
}

// ---------------------------------------------------------------------------
// Little-endian bounds-checked readers
// ---------------------------------------------------------------------------

fn read_u16_le(buf: &[u8], offset: usize) -> Option<u16> {
    let slice = buf.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let slice = buf.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i32_le(buf: &[u8], offset: usize) -> Option<i32> {
    read_u32_le(buf, offset).map(|v| v as i32)
}

// ---------------------------------------------------------------------------
// Binary AXML decoder
// ---------------------------------------------------------------------------

fn decode_axml_events(bytes: &[u8]) -> Result<Vec<ManifestEvent>, NativeError> {
    let root_header_size = read_u16_le(bytes, 2)
        .ok_or_else(|| NativeError::InvalidAxml("truncated root header".to_string()))?
        as usize;
    let root_size = read_u32_le(bytes, 4)
        .ok_or_else(|| NativeError::InvalidAxml("truncated root chunk size".to_string()))?
        as usize;

    if root_size < root_header_size {
        return Err(NativeError::InvalidAxml(format!(
            "root chunk size ({root_size}) smaller than header size ({root_header_size})"
        )));
    }
    if root_size > bytes.len() {
        return Err(NativeError::InvalidAxml(format!(
            "truncated root chunk (declared {root_size} bytes, got {} bytes)",
            bytes.len()
        )));
    }

    let end = root_size;
    let mut offset = root_header_size;
    let mut string_pool: Vec<String> = Vec::new();
    let mut resource_map: Vec<u32> = Vec::new();
    let mut events: Vec<ManifestEvent> = Vec::new();
    let mut depth = 0usize;

    while offset.saturating_add(8) <= end {
        if events.len() >= MAX_EVENTS {
            break;
        }
        let Some(chunk_type) = read_u16_le(bytes, offset) else {
            break;
        };
        let Some(header_size) = read_u16_le(bytes, offset.saturating_add(2)) else {
            break;
        };
        let Some(chunk_size) = read_u32_le(bytes, offset.saturating_add(4)) else {
            break;
        };

        let header_size = header_size as usize;
        let chunk_size = chunk_size as usize;
        if chunk_size < 8 || header_size < 8 || header_size > chunk_size {
            return Err(NativeError::InvalidAxml(format!(
                "invalid chunk header at offset {offset}"
            )));
        }
        let Some(chunk_end) = offset.checked_add(chunk_size) else {
            return Err(NativeError::InvalidAxml("chunk size overflow".to_string()));
        };
        if chunk_end > end {
            return Err(NativeError::InvalidAxml(format!(
                "truncated chunk at offset {offset} (end {chunk_end} > {end})"
            )));
        }
        let chunk = &bytes[offset..chunk_end];

        match chunk_type {
            RES_STRING_POOL_TYPE => {
                string_pool = parse_string_pool(chunk, header_size)?;
            }
            RES_XML_RESOURCE_MAP_TYPE => {
                resource_map = parse_resource_map(chunk, header_size);
            }
            RES_XML_START_ELEMENT_TYPE => {
                if depth >= MAX_DEPTH {
                    return Err(NativeError::InvalidAxml(
                        "XML nesting depth exceeded safety limit".to_string(),
                    ));
                }
                depth += 1;
                if let Some(ev) =
                    parse_start_element(chunk, header_size, &string_pool, &resource_map)
                {
                    events.push(ev);
                }
            }
            RES_XML_END_ELEMENT_TYPE => {
                depth = depth.saturating_sub(1);
                if let Some(ev) = parse_end_element(chunk, header_size, &string_pool) {
                    events.push(ev);
                }
            }
            RES_XML_CDATA_TYPE => {
                if let Some(data_idx) = header_size
                    .checked_add(0)
                    .and_then(|h| read_i32_le(chunk, h))
                {
                    if let Some(txt) = pool_string(&string_pool, data_idx) {
                        let trimmed = txt.trim();
                        if !trimmed.is_empty() {
                            events.push(ManifestEvent::Text(trimmed.to_string()));
                        }
                    }
                }
            }
            _ => {
                // Skip namespaces, CDATA, or unknown optional chunks safely.
            }
        }

        offset = chunk_end;
    }

    Ok(events)
}

fn parse_string_pool(chunk: &[u8], header_size: usize) -> Result<Vec<String>, NativeError> {
    if chunk.len() < 28 || header_size > chunk.len() {
        return Err(NativeError::InvalidAxml(
            "truncated string pool header".to_string(),
        ));
    }
    let string_count = read_u32_le(chunk, 8).unwrap_or(0) as usize;
    let flags = read_u32_le(chunk, 16).unwrap_or(0);
    let strings_start = read_u32_le(chunk, 20).unwrap_or(0) as usize;
    let is_utf8 = (flags & UTF8_FLAG) != 0;

    if string_count > MAX_STRING_POOL_COUNT {
        return Err(NativeError::InvalidAxml(format!(
            "string pool count {string_count} exceeds limit"
        )));
    }
    if strings_start > chunk.len() {
        return Err(NativeError::InvalidAxml(
            "string pool data offset out of bounds".to_string(),
        ));
    }

    let mut out = Vec::with_capacity(string_count.min(4096));
    for i in 0..string_count {
        let Some(off_pos) = i.checked_mul(4).and_then(|v| header_size.checked_add(v)) else {
            break;
        };
        let Some(rel_off) = read_u32_le(chunk, off_pos) else {
            break;
        };
        let str_pos = strings_start.checked_add(rel_off as usize).ok_or_else(|| {
            NativeError::InvalidAxml("string pool entry offset overflow".to_string())
        })?;
        if str_pos >= chunk.len() {
            return Err(NativeError::InvalidAxml(format!(
                "string pool entry offset {str_pos} out of bounds ({})",
                chunk.len()
            )));
        }
        let decoded = if is_utf8 {
            decode_pool_utf8(&chunk[str_pos..])?
        } else {
            decode_pool_utf16(&chunk[str_pos..])?
        };
        out.push(decoded);
    }

    Ok(out)
}

fn decode_pool_utf8(data: &[u8]) -> Result<String, NativeError> {
    // Format: [utf16_len: 1 or 2 bytes][utf8_byte_len: 1 or 2 bytes][bytes][0x00]
    let mut pos = 0usize;
    let &first = data
        .get(pos)
        .ok_or_else(|| NativeError::InvalidAxml("truncated UTF-8 string header".to_string()))?;
    pos += if (first & 0x80) != 0 { 2 } else { 1 };

    let &len_b0 = data.get(pos).ok_or_else(|| {
        NativeError::InvalidAxml("truncated UTF-8 string byte length".to_string())
    })?;
    let byte_len = if (len_b0 & 0x80) != 0 {
        let &len_b1 = data.get(pos + 1).ok_or_else(|| {
            NativeError::InvalidAxml("truncated UTF-8 string extended length".to_string())
        })?;
        pos += 2;
        (((len_b0 & 0x7F) as usize) << 8) | (len_b1 as usize)
    } else {
        pos += 1;
        len_b0 as usize
    };

    let end = pos
        .checked_add(byte_len)
        .ok_or_else(|| NativeError::InvalidAxml("UTF-8 string length overflow".to_string()))?;
    let slice = data.get(pos..end).ok_or_else(|| {
        NativeError::InvalidAxml(format!(
            "truncated UTF-8 string pool entry (end {end} > {})",
            data.len()
        ))
    })?;
    Ok(String::from_utf8_lossy(slice).into_owned())
}

fn decode_pool_utf16(data: &[u8]) -> Result<String, NativeError> {
    // Format: [u16 char_len (or high-bit 32-bit len)][utf16le code units][0x0000]
    let first = read_u16_le(data, 0)
        .ok_or_else(|| NativeError::InvalidAxml("truncated UTF-16 string length".to_string()))?;
    let (char_len, start) = if (first & 0x8000) != 0 {
        let second = read_u16_le(data, 2).ok_or_else(|| {
            NativeError::InvalidAxml("truncated UTF-16 extended length".to_string())
        })?;
        let len = (((first & 0x7FFF) as usize) << 16) | (second as usize);
        (len, 4usize)
    } else {
        (first as usize, 2usize)
    };

    let byte_len = char_len.checked_mul(2).ok_or_else(|| {
        NativeError::InvalidAxml("UTF-16 string byte length overflow".to_string())
    })?;
    let end = start
        .checked_add(byte_len)
        .ok_or_else(|| NativeError::InvalidAxml("UTF-16 string end offset overflow".to_string()))?;
    let slice = data.get(start..end).ok_or_else(|| {
        NativeError::InvalidAxml(format!(
            "truncated UTF-16 string pool entry (end {end} > {})",
            data.len()
        ))
    })?;
    let units: Vec<u16> = slice
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

fn parse_resource_map(chunk: &[u8], header_size: usize) -> Vec<u32> {
    if header_size > chunk.len() {
        return Vec::new();
    }
    chunk[header_size..]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&b| u32::from_le_bytes(b))
        .collect()
}

fn pool_string(pool: &[String], index: i32) -> Option<String> {
    if index < 0 {
        return None;
    }
    pool.get(index as usize).cloned()
}

fn known_android_attr_name(res_id: u32) -> Option<&'static str> {
    match res_id {
        0x0101_0000 => Some("theme"),
        0x0101_0001 => Some("label"),
        0x0101_0003 => Some("name"),
        0x0101_0006 => Some("permission"),
        0x0101_0007 => Some("readPermission"),
        0x0101_0008 => Some("writePermission"),
        0x0101_0009 => Some("protectionLevel"),
        0x0101_000f => Some("debuggable"),
        0x0101_0010 => Some("exported"),
        0x0101_0018 => Some("authorities"),
        0x0101_001b => Some("grantUriPermissions"),
        0x0101_0026 => Some("mimeType"),
        0x0101_0027 => Some("scheme"),
        0x0101_0028 => Some("host"),
        0x0101_002a => Some("path"),
        0x0101_002b => Some("pathPrefix"),
        0x0101_002c => Some("pathPattern"),
        0x0101_0012 => Some("taskAffinity"),
        0x0101_001d => Some("launchMode"),
        0x0101_0204 => Some("allowTaskReparenting"),
        0x0101_020c => Some("minSdkVersion"),
        0x0101_021b => Some("versionCode"),
        0x0101_021c => Some("versionName"),
        0x0101_0270 => Some("targetSdkVersion"),
        0x0101_0271 => Some("maxSdkVersion"),
        0x0101_0280 => Some("allowBackup"),
        0x0101_04ea => Some("extractNativeLibs"),
        0x0101_04ec => Some("usesCleartextTraffic"),
        0x0101_04ee => Some("autoVerify"),
        0x0101_0527 => Some("networkSecurityConfig"),
        0x0101_0572 => Some("compileSdkVersion"),
        _ => None,
    }
}

fn parse_start_element(
    chunk: &[u8],
    header_size: usize,
    pool: &[String],
    resource_map: &[u32],
) -> Option<ManifestEvent> {
    if chunk.len() < header_size.checked_add(20)? {
        return None;
    }
    let line = read_u32_le(chunk, 8).filter(|&l| l > 0);
    let name_idx = read_i32_le(chunk, header_size.checked_add(4)?)?;
    let elem_name = pool_string(pool, name_idx).unwrap_or_default();

    let attr_start = read_u16_le(chunk, header_size.checked_add(8)?)? as usize;
    let attr_size = read_u16_le(chunk, header_size.checked_add(10)?)? as usize;
    let attr_count = read_u16_le(chunk, header_size.checked_add(12)?)? as usize;

    let mut attrs = Vec::with_capacity(attr_count.min(MAX_ATTR_COUNT));
    if attr_size >= 20 {
        let base = header_size.checked_add(attr_start)?;
        for i in 0..attr_count.min(MAX_ATTR_COUNT) {
            let Some(off) = i.checked_mul(attr_size).and_then(|v| base.checked_add(v)) else {
                break;
            };
            if off.saturating_add(20) > chunk.len() {
                break;
            }
            let attr_name_idx = read_i32_le(chunk, off + 4).unwrap_or(-1);
            let raw_value_idx = read_i32_le(chunk, off + 8).unwrap_or(-1);
            let data_type = chunk.get(off + 15).copied().unwrap_or(0);
            let data_val = read_u32_le(chunk, off + 16).unwrap_or(0);

            let attr_name = pool_string(pool, attr_name_idx)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    if attr_name_idx >= 0 {
                        resource_map
                            .get(attr_name_idx as usize)
                            .and_then(|&id| known_android_attr_name(id))
                            .map(str::to_string)
                    } else {
                        None
                    }
                })
                .unwrap_or_default();

            let value = match data_type {
                TYPE_STRING => pool_string(pool, data_val as i32)
                    .or_else(|| pool_string(pool, raw_value_idx))
                    .unwrap_or_default(),
                TYPE_INT_BOOLEAN => {
                    if data_val != 0 {
                        "true".to_string()
                    } else {
                        "false".to_string()
                    }
                }
                TYPE_INT_DEC => (data_val as i32).to_string(),
                TYPE_INT_HEX => format!("0x{data_val:x}"),
                TYPE_REFERENCE => format!("@0x{data_val:08x}"),
                _ => pool_string(pool, raw_value_idx).unwrap_or_default(),
            };

            if !attr_name.is_empty() {
                if attr_name == "versionName"
                    && data_type != TYPE_STRING
                    && data_type != TYPE_REFERENCE
                    && pool_string(pool, raw_value_idx).is_none()
                {
                    continue;
                }
                attrs.push((attr_name, value));
            }
        }
    }

    Some(ManifestEvent::StartElement {
        name: elem_name,
        attrs,
        line,
    })
}

/// Reads an Android XML resource file (plain UTF-8 XML or compiled binary AXML)
/// and returns decoded UTF-8 XML text.
pub fn read_android_xml_file(path: &Path) -> Result<String, NativeError> {
    let bytes = fs::read(path).map_err(|source| NativeError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    decode_android_xml_bytes(&bytes)
}

/// Decodes raw Android XML bytes (plain UTF-8 XML or compiled binary AXML) into XML text.
pub fn decode_android_xml_bytes(bytes: &[u8]) -> Result<String, NativeError> {
    if !is_axml(bytes) {
        return Ok(String::from_utf8_lossy(bytes).into_owned());
    }
    let events = decode_axml_events(bytes)?;
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    for ev in events {
        match ev {
            ManifestEvent::StartElement { name, attrs, .. } => {
                xml.push('<');
                xml.push_str(&xml_escape_text(&name));
                for (k, v) in attrs {
                    xml.push(' ');
                    xml.push_str(&xml_escape_text(&k));
                    xml.push_str("=\"");
                    xml.push_str(&xml_escape_text(&v));
                    xml.push('"');
                }
                xml.push('>');
            }
            ManifestEvent::EndElement { name } => {
                xml.push_str("</");
                xml.push_str(&xml_escape_text(&name));
                xml.push('>');
                xml.push('\n');
            }
            ManifestEvent::Text(t) => {
                xml.push_str(&xml_escape_text(&t));
            }
        }
    }
    Ok(xml)
}

fn xml_escape_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn parse_end_element(chunk: &[u8], header_size: usize, pool: &[String]) -> Option<ManifestEvent> {
    if chunk.len() < header_size.checked_add(8)? {
        return None;
    }
    let name_idx = read_i32_le(chunk, header_size.checked_add(4)?)?;
    let elem_name = pool_string(pool, name_idx).unwrap_or_default();
    Some(ManifestEvent::EndElement { name: elem_name })
}

// ---------------------------------------------------------------------------
// Plain XML decoder (quick-xml fallback)
// ---------------------------------------------------------------------------

fn line_at_offset(bytes: &[u8], offset: usize) -> u32 {
    let slice = &bytes[..offset.min(bytes.len())];
    slice.iter().filter(|&&b| b == b'\n').count() as u32 + 1
}

fn strip_xml_prefix(name: &str) -> &str {
    name.rsplit_once(':')
        .map(|(_, local)| local)
        .unwrap_or(name)
}

fn decode_plain_xml_events(bytes: &[u8]) -> Result<Vec<ManifestEvent>, NativeError> {
    let trimmed = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let mut reader = Reader::from_reader(trimmed);
    reader.config_mut().trim_text(true);

    let mut events = Vec::new();
    let mut buf = Vec::new();

    loop {
        if events.len() >= MAX_EVENTS {
            break;
        }
        let pos = reader.buffer_position() as usize;
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                let attrs = collect_xml_attrs(&e, &reader)?;
                events.push(ManifestEvent::StartElement {
                    name,
                    attrs,
                    line: Some(line_at_offset(trimmed, pos)),
                });
            }
            Ok(Event::Empty(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                let attrs = collect_xml_attrs(&e, &reader)?;
                events.push(ManifestEvent::StartElement {
                    name: name.clone(),
                    attrs,
                    line: Some(line_at_offset(trimmed, pos)),
                });
                events.push(ManifestEvent::EndElement { name });
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                events.push(ManifestEvent::EndElement { name });
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(NativeError::InvalidXml(err.to_string()));
            }
        }
        buf.clear();
    }

    Ok(events)
}

fn collect_xml_attrs(
    e: &quick_xml::events::BytesStart<'_>,
    reader: &Reader<&[u8]>,
) -> Result<Vec<(String, String)>, NativeError> {
    let mut attrs = Vec::new();
    for attr_res in e.attributes() {
        let attr = attr_res.map_err(|err| NativeError::InvalidXml(err.to_string()))?;
        let raw_key = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
        let key = strip_xml_prefix(&raw_key).to_string();
        let value = attr
            .decode_and_unescape_value(reader.decoder())
            .map_err(|err| NativeError::InvalidXml(err.to_string()))?
            .into_owned();
        attrs.push((key, value));
    }
    Ok(attrs)
}

// ---------------------------------------------------------------------------
// Semantic manifest extraction & security findings
// ---------------------------------------------------------------------------

fn find_attr<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| strip_xml_prefix(k) == key)
        .map(|(_, v)| v.as_str())
}

fn parse_bool_attr(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "-1" | "0xffffffff" => Some(true),
        "false" | "0" | "0x0" => Some(false),
        _ => None,
    }
}

fn parse_u32_attr(value: &str) -> Option<u32> {
    let trimmed = value.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}

fn parse_i64_attr(value: &str) -> Option<i64> {
    let trimmed = value.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        i64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<i64>().ok()
    }
}

fn qualify_component_name(package: &str, raw_name: &str) -> String {
    if raw_name.is_empty() || package.is_empty() {
        return raw_name.to_string();
    }
    if raw_name.starts_with('.') {
        format!("{package}{raw_name}")
    } else if !raw_name.contains('.') {
        format!("{package}.{raw_name}")
    } else {
        raw_name.to_string()
    }
}

fn decode_protection_level(raw: &str) -> String {
    let trimmed = raw.trim();
    let numeric = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    };

    let Some(mask) = numeric else {
        return trimmed.to_string();
    };

    let base = match mask & 0x0F {
        0 => "normal",
        1 => "dangerous",
        2 => "signature",
        3 => "signatureOrSystem",
        4 => "internal",
        _ => "unknown",
    };

    let mut flags = vec![base];
    if (mask & 0x10) != 0 {
        flags.push("privileged");
    }
    if (mask & 0x20) != 0 {
        flags.push("development");
    }
    if (mask & 0x40) != 0 {
        flags.push("appop");
    }
    if (mask & 0x100) != 0 {
        flags.push("installer");
    }
    flags.join("|")
}

fn is_launcher_only_activity(comp: &Component) -> bool {
    if comp.kind != ComponentKind::Activity || !comp.deep_links.is_empty() {
        return false;
    }
    if comp.intent_filters.is_empty() {
        return false;
    }
    comp.intent_filters.iter().all(|f| {
        let has_main = f.actions.iter().any(|a| a == "android.intent.action.MAIN");
        let has_launcher = f.categories.iter().any(|c| {
            c == "android.intent.category.LAUNCHER"
                || c == "android.intent.category.LEANBACK_LAUNCHER"
        });
        has_main && has_launcher && f.actions.len() == 1 && f.data_schemes.is_empty()
    })
}

fn resolve_exported(comp: &mut Component, target_sdk: Option<u32>, min_sdk: Option<u32>) {
    if comp.exported_explicit {
        return;
    }
    let has_filters = !comp.intent_filters.is_empty();
    comp.exported = match comp.kind {
        ComponentKind::Provider => {
            let effective_sdk = target_sdk.or(min_sdk).unwrap_or(16);
            effective_sdk < 17
        }
        ComponentKind::Activity
        | ComponentKind::ActivityAlias
        | ComponentKind::Service
        | ComponentKind::Receiver => has_filters,
    };
}

fn build_deep_links(comp: &Component) -> Vec<DeepLink> {
    let mut links = Vec::new();
    for filter in &comp.intent_filters {
        for scheme in &filter.data_schemes {
            if filter.data_hosts.is_empty() {
                links.push(DeepLink {
                    scheme: scheme.clone(),
                    host: None,
                    path: filter.data_paths.first().cloned(),
                    component: comp.name.clone(),
                    auto_verify: filter.auto_verify,
                });
            } else {
                for host in &filter.data_hosts {
                    if filter.data_paths.is_empty() {
                        links.push(DeepLink {
                            scheme: scheme.clone(),
                            host: Some(host.clone()),
                            path: None,
                            component: comp.name.clone(),
                            auto_verify: filter.auto_verify,
                        });
                    } else {
                        for path in &filter.data_paths {
                            links.push(DeepLink {
                                scheme: scheme.clone(),
                                host: Some(host.clone()),
                                path: Some(path.clone()),
                                component: comp.name.clone(),
                                auto_verify: filter.auto_verify,
                            });
                        }
                    }
                }
            }
        }
    }
    links
}

#[derive(Debug)]
struct PendingComponent {
    component: Component,
    line: Option<u32>,
}

fn extract_metadata_and_findings(events: &[ManifestEvent]) -> ParsedManifest {
    let mut meta = AppMetadata::default();
    let mut pending_components: Vec<PendingComponent> = Vec::new();
    let mut current_component: Option<PendingComponent> = None;
    let mut current_filter: Option<IntentFilter> = None;

    let mut app_line: Option<u32> = None;
    let mut perm_def_lines: Vec<(String, String, Option<u32>)> = Vec::new();
    let mut has_data_extraction_rules = false;
    let mut has_full_backup_content = false;
    let mut test_only = false;
    let mut request_legacy_external_storage = false;
    let mut task_hijack_components: Vec<(String, Option<u32>)> = Vec::new();

    for event in events {
        match event {
            ManifestEvent::StartElement { name, attrs, line } => match name.as_str() {
                "manifest" => {
                    if let Some(pkg) = find_attr(attrs, "package") {
                        meta.package_name = pkg.to_string();
                    }
                    if let Some(vn) = find_attr(attrs, "versionName").filter(|s| !s.is_empty()) {
                        meta.version_name = Some(vn.to_string());
                    }
                    if let Some(vc) = find_attr(attrs, "versionCode").and_then(parse_i64_attr) {
                        meta.version_code = Some(vc);
                    }
                    if let Some(cs) = find_attr(attrs, "compileSdkVersion").and_then(parse_u32_attr)
                    {
                        meta.compile_sdk = Some(cs);
                    }
                }
                "uses-sdk" => {
                    if let Some(min) = find_attr(attrs, "minSdkVersion").and_then(parse_u32_attr) {
                        meta.min_sdk = Some(min);
                    }
                    if let Some(target) =
                        find_attr(attrs, "targetSdkVersion").and_then(parse_u32_attr)
                    {
                        meta.target_sdk = Some(target);
                    }
                }
                "uses-permission" | "uses-permission-sdk-23" => {
                    if let Some(perm_name) = find_attr(attrs, "name") {
                        meta.permissions.push(PermissionDecl {
                            name: perm_name.to_string(),
                            is_definition: false,
                            protection_level: None,
                            max_sdk_version: find_attr(attrs, "maxSdkVersion")
                                .and_then(parse_u32_attr),
                        });
                    }
                }
                "permission" => {
                    if let Some(perm_name) = find_attr(attrs, "name") {
                        let prot = find_attr(attrs, "protectionLevel").map(decode_protection_level);
                        if let Some(ref level) = prot {
                            perm_def_lines.push((perm_name.to_string(), level.clone(), *line));
                        }
                        meta.permissions.push(PermissionDecl {
                            name: perm_name.to_string(),
                            is_definition: true,
                            protection_level: prot,
                            max_sdk_version: None,
                        });
                    }
                }
                "application" => {
                    app_line = *line;
                    if let Some(app_cls) = find_attr(attrs, "name") {
                        meta.application_class =
                            Some(qualify_component_name(&meta.package_name, app_cls));
                    }
                    if let Some(label) = find_attr(attrs, "label") {
                        meta.app_name = Some(label.to_string());
                    }
                    if let Some(dbg) = find_attr(attrs, "debuggable").and_then(parse_bool_attr) {
                        meta.debuggable = dbg;
                    }
                    if let Some(backup) = find_attr(attrs, "allowBackup").and_then(parse_bool_attr)
                    {
                        meta.allow_backup = Some(backup);
                    }
                    if let Some(clear) =
                        find_attr(attrs, "usesCleartextTraffic").and_then(parse_bool_attr)
                    {
                        meta.uses_cleartext_traffic = Some(clear);
                    }
                    if let Some(nsc) = find_attr(attrs, "networkSecurityConfig") {
                        meta.network_security_config = Some(nsc.to_string());
                    }
                    if let Some(ext) =
                        find_attr(attrs, "extractNativeLibs").and_then(parse_bool_attr)
                    {
                        meta.extract_native_libs = Some(ext);
                    }
                    if find_attr(attrs, "dataExtractionRules").is_some() {
                        has_data_extraction_rules = true;
                    }
                    if find_attr(attrs, "fullBackupContent").is_some() {
                        has_full_backup_content = true;
                    }
                    if find_attr(attrs, "testOnly")
                        .and_then(parse_bool_attr)
                        .unwrap_or(false)
                    {
                        test_only = true;
                    }
                    if find_attr(attrs, "requestLegacyExternalStorage")
                        .and_then(parse_bool_attr)
                        .unwrap_or(false)
                    {
                        request_legacy_external_storage = true;
                    }
                }
                "activity" | "activity-alias" | "service" | "receiver" | "provider" => {
                    let kind = match name.as_str() {
                        "activity" => ComponentKind::Activity,
                        "activity-alias" => ComponentKind::ActivityAlias,
                        "service" => ComponentKind::Service,
                        "receiver" => ComponentKind::Receiver,
                        _ => ComponentKind::Provider,
                    };
                    let raw_name = find_attr(attrs, "name").unwrap_or("");
                    let qualified = qualify_component_name(&meta.package_name, raw_name);
                    if kind == ComponentKind::Activity {
                        let raw_affinity = find_attr(attrs, "taskAffinity");
                        let explicitly_cleared = raw_affinity.is_some_and(|a| a.trim().is_empty());
                        let is_single_task = find_attr(attrs, "launchMode")
                            .is_some_and(|m| m.eq_ignore_ascii_case("singleTask") || m == "2");
                        let allow_reparent = find_attr(attrs, "allowTaskReparenting")
                            .and_then(parse_bool_attr)
                            .unwrap_or(false);
                        // StrandHogg 1.0/2.0: singleTask with default or custom non-empty affinity,
                        // or allowTaskReparenting="true" without clearing taskAffinity="".
                        if !explicitly_cleared && (is_single_task || allow_reparent) {
                            task_hijack_components.push((qualified.clone(), *line));
                        }
                    }
                    let exported_opt = find_attr(attrs, "exported").and_then(parse_bool_attr);
                    let authorities = find_attr(attrs, "authorities")
                        .map(|s| {
                            s.split(';')
                                .map(str::trim)
                                .filter(|p| !p.is_empty())
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();

                    current_component = Some(PendingComponent {
                        component: Component {
                            name: qualified,
                            kind,
                            exported: exported_opt.unwrap_or(false),
                            exported_explicit: exported_opt.is_some(),
                            permission: find_attr(attrs, "permission").map(str::to_string),
                            read_permission: find_attr(attrs, "readPermission").map(str::to_string),
                            write_permission: find_attr(attrs, "writePermission")
                                .map(str::to_string),
                            authorities,
                            grant_uri_permissions: find_attr(attrs, "grantUriPermissions")
                                .and_then(parse_bool_attr)
                                .unwrap_or(false),
                            intent_filters: Vec::new(),
                            deep_links: Vec::new(),
                        },
                        line: *line,
                    });
                }
                "intent-filter" => {
                    if current_component.is_some() {
                        current_filter = Some(IntentFilter {
                            auto_verify: find_attr(attrs, "autoVerify")
                                .and_then(parse_bool_attr)
                                .unwrap_or(false),
                            ..IntentFilter::default()
                        });
                    }
                }
                "action" => {
                    if let (Some(filter), Some(action)) =
                        (current_filter.as_mut(), find_attr(attrs, "name"))
                    {
                        filter.actions.push(action.to_string());
                    }
                }
                "category" => {
                    if let (Some(filter), Some(cat)) =
                        (current_filter.as_mut(), find_attr(attrs, "name"))
                    {
                        filter.categories.push(cat.to_string());
                    }
                }
                "data" => {
                    if let Some(filter) = current_filter.as_mut() {
                        if let Some(scheme) = find_attr(attrs, "scheme") {
                            filter.data_schemes.push(scheme.to_string());
                        }
                        if let Some(host) = find_attr(attrs, "host") {
                            filter.data_hosts.push(host.to_string());
                        }
                        for path_key in ["path", "pathPrefix", "pathPattern"] {
                            if let Some(p) = find_attr(attrs, path_key) {
                                filter.data_paths.push(p.to_string());
                            }
                        }
                        if let Some(mime) = find_attr(attrs, "mimeType") {
                            filter.data_mime_types.push(mime.to_string());
                        }
                    }
                }
                _ => {}
            },
            ManifestEvent::EndElement { name } => match name.as_str() {
                "intent-filter" => {
                    if let (Some(pending), Some(filter)) =
                        (current_component.as_mut(), current_filter.take())
                    {
                        pending.component.intent_filters.push(filter);
                    }
                }
                "activity" | "activity-alias" | "service" | "receiver" | "provider" => {
                    if let Some(pending) = current_component.take() {
                        pending_components.push(pending);
                    }
                }
                _ => {}
            },
            ManifestEvent::Text(_) => {}
        }
    }

    // Resolve exported status and deep links after target_sdk/min_sdk are known.
    for pending in &mut pending_components {
        resolve_exported(&mut pending.component, meta.target_sdk, meta.min_sdk);
        pending.component.deep_links = build_deep_links(&pending.component);
    }

    let mut findings =
        build_manifest_findings(&meta, &pending_components, app_line, &perm_def_lines);

    // WP6: additional API 31+ and attack-surface checks.
    if meta.target_sdk.unwrap_or(0) >= 31
        && meta.allow_backup != Some(false)
        && !has_data_extraction_rules
        && !has_full_backup_content
    {
        let ev = manifest_evidence(
            app_line,
            "<application ... /> (missing android:dataExtractionRules / android:fullBackupContent)"
                .to_string(),
            Some("application.dataExtractionRules".to_string()),
        );
        findings.push(simple_manifest_finding(
            "manifest.missing_data_extraction_rules",
            "Missing dataExtractionRules / fullBackupContent on API 31+ target".to_string(),
            Category::Storage,
            Severity::Low,
            ev,
            "Define `android:dataExtractionRules` (API 31+) or disable backups with `android:allowBackup=\"false\"`.",
            "CWE-530",
            "MASVS-STORAGE-2",
        ));
    }

    if test_only {
        let ev = manifest_evidence(
            app_line,
            "<application android:testOnly=\"true\" />".to_string(),
            Some("application.testOnly".to_string()),
        );
        findings.push(simple_manifest_finding(
            "manifest.test_only",
            "Application has android:testOnly=\"true\"".to_string(),
            Category::Manifest,
            Severity::Low,
            ev,
            "Remove `android:testOnly=\"true\"` from release builds.",
            "CWE-489",
            "MASVS-RESILIENCE-1",
        ));
    }

    if request_legacy_external_storage {
        let ev = manifest_evidence(
            app_line,
            "<application android:requestLegacyExternalStorage=\"true\" />".to_string(),
            Some("application.requestLegacyExternalStorage".to_string()),
        );
        findings.push(simple_manifest_finding(
            "manifest.legacy_external_storage",
            "Application requests legacy external storage".to_string(),
            Category::Storage,
            Severity::Low,
            ev,
            "Migrate to scoped storage APIs (MediaStore / SAF) and remove `android:requestLegacyExternalStorage`.",
            "CWE-276",
            "MASVS-STORAGE-2",
        ));
    }

    for (cls, line) in task_hijack_components {
        let ev = manifest_evidence(
            line,
            format!(
                r#"<activity android:name="{cls}" android:launchMode="singleTask" android:taskAffinity="..." />"#
            ),
            Some(cls.clone()),
        );
        findings.push(simple_manifest_finding(
            "manifest.task_hijack",
            format!("Potential task-hijacking configuration on {cls}"),
            Category::Components,
            Severity::Medium,
            ev,
            "Set `android:taskAffinity=\"\"` on sensitive activities or avoid combining custom `taskAffinity` with `singleTask`.",
            "CWE-1021",
            "MASVS-PLATFORM-1",
        ));
    }

    if meta
        .permissions
        .iter()
        .any(|p| p.name == "android.permission.QUERY_ALL_PACKAGES")
    {
        let ev = manifest_evidence(
            None,
            r#"<uses-permission android:name="android.permission.QUERY_ALL_PACKAGES" />"#
                .to_string(),
            Some("android.permission.QUERY_ALL_PACKAGES".to_string()),
        );
        findings.push(simple_manifest_finding(
            "manifest.query_all_packages",
            "Over-broad package visibility permission (QUERY_ALL_PACKAGES)".to_string(),
            Category::Privacy,
            Severity::Info,
            ev,
            "Replace `QUERY_ALL_PACKAGES` with narrow `<queries>` entries where possible.",
            "CWE-250",
            "MASVS-PRIVACY-1",
        ));
    }

    for pending in &pending_components {
        let comp = &pending.component;
        if comp.kind == ComponentKind::Provider && comp.exported && comp.grant_uri_permissions {
            let ev = manifest_evidence(
                pending.line,
                format!(
                    r#"<provider android:name="{}" android:exported="true" android:grantUriPermissions="true" />"#,
                    comp.name
                ),
                Some(comp.name.clone()),
            );
            findings.push(simple_manifest_finding(
                "manifest.provider_grant_uri_permissions",
                format!(
                    "Exported ContentProvider '{}' enables grantUriPermissions",
                    comp.name
                ),
                Category::Components,
                Severity::High,
                ev,
                "Set `android:exported=\"false\"` on FileProvider/ContentProvider or restrict URI grant paths tightly.",
                "CWE-926",
                "MASVS-PLATFORM-1",
            ));
        }

        if comp.exported {
            for filter in &comp.intent_filters {
                let is_browsable_view = filter
                    .actions
                    .iter()
                    .any(|a| a == "android.intent.action.VIEW")
                    && filter
                        .categories
                        .iter()
                        .any(|c| c == "android.intent.category.BROWSABLE");
                for scheme in &filter.data_schemes {
                    let s_lower = scheme.to_ascii_lowercase();
                    if s_lower == "http" || s_lower == "https" {
                        if is_browsable_view && !filter.auto_verify {
                            let host_desc =
                                filter.data_hosts.first().map(String::as_str).unwrap_or("*");
                            let ev = manifest_evidence(
                                pending.line,
                                format!(
                                    r#"<activity android:name="{}" ...><intent-filter><data android:scheme="{scheme}" android:host="{host_desc}" /></intent-filter>"#,
                                    comp.name
                                ),
                                Some(comp.name.clone()),
                            );
                            findings.push(simple_manifest_finding(
                                "manifest.applink_missing_autoverify",
                                format!(
                                    "Web deep link ({scheme}://{host_desc}) on '{}' lacks android:autoVerify=\"true\"",
                                    comp.name
                                ),
                                Category::Components,
                                Severity::Medium,
                                ev,
                                "Add `android:autoVerify=\"true\"` and host a valid `assetlinks.json` to prevent link hijacking.",
                                "CWE-939",
                                "MASVS-PLATFORM-3",
                            ));
                        }
                    } else if !s_lower.is_empty() {
                        let ev = manifest_evidence(
                            pending.line,
                            format!(
                                r#"<activity android:name="{}" ...><data android:scheme="{scheme}" /></activity>"#,
                                comp.name
                            ),
                            Some(comp.name.clone()),
                        );
                        findings.push(simple_manifest_finding(
                            "manifest.custom_scheme_deeplink",
                            format!(
                                "Custom-scheme deep link ({scheme}://) registered on '{}'",
                                comp.name
                            ),
                            Category::Components,
                            Severity::Low,
                            ev,
                            "Prefer verified HTTPS App Links (`android:autoVerify=\"true\"`) over custom URI schemes, which any app can intercept.",
                            "CWE-939",
                            "MASVS-PLATFORM-3",
                        ));
                    }
                }
            }
        }
    }

    sort_findings(&mut findings);

    let mut components: Vec<Component> = pending_components
        .into_iter()
        .map(|p| p.component)
        .collect();
    sort_components(&mut components);
    meta.components = components;

    ParsedManifest {
        metadata: meta,
        findings,
    }
}

fn manifest_evidence(line: Option<u32>, snippet: String, symbol: Option<String>) -> Evidence {
    Evidence {
        file: MANIFEST_FILE.to_string(),
        line_range: line.map(LineRange::single),
        snippet,
        tool: TOOL_ID.to_string(),
        jadx_link: None,
        symbol,
    }
}

fn build_manifest_findings(
    meta: &AppMetadata,
    components: &[PendingComponent],
    app_line: Option<u32>,
    perm_defs: &[(String, String, Option<u32>)],
) -> Vec<Finding> {
    let mut findings = Vec::new();

    // 1. android:debuggable="true"
    if meta.debuggable {
        let rule_id = "manifest.debuggable";
        let ev = manifest_evidence(
            app_line,
            r#"<application android:debuggable="true" ...>"#.to_string(),
            Some("application.debuggable".to_string()),
        );
        findings.push(Finding {
            id: compute_finding_id(rule_id, MANIFEST_FILE, ev.line_range, "debuggable"),
            rule_id: rule_id.to_string(),
            title: format!(
                "Application '{}' is debuggable (android:debuggable=\"true\")",
                meta.package_name
            ),
            category: Category::Manifest,
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            summary: "The application manifest enables debugging in a packaged build.".to_string(),
            impact: "Attackers with ADB access can attach a debugger, inspect memory, extract private app data, and bypass runtime protections.".to_string(),
            evidence: vec![ev],
            remediation: Remediation {
                summary: "Set android:debuggable=\"false\" (or omit it) in release builds.".to_string(),
                severity_justification: "Direct debugger attachment enables full runtime compromise via ADB.".to_string(),
                code_fix: Some(CodeSnippetFix {
                    language: "xml".to_string(),
                    before: r#"<application android:debuggable="true">"#.to_string(),
                    after: r#"<application android:debuggable="false">"#.to_string(),
                }),
                effort: "low".to_string(),
                references: vec!["https://developer.android.com/guide/topics/manifest/application-element#debug".to_string()],
            },
            standards: Standards {
                masvs: vec!["MASVS-RESILIENCE-2".to_string()],
                mastg: vec!["MASTG-TEST-0039".to_string()],
                cwe: vec!["CWE-489".to_string()],
                ..Standards::default()
            },
            cves: Vec::new(),
            reachability: Default::default(),
            sources: vec![TOOL_ID.to_string()],
            tags: vec!["manifest".to_string(), "debuggable".to_string()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    // 2. android:allowBackup="true"
    if meta.allow_backup == Some(true) {
        let rule_id = "manifest.allow_backup";
        let ev = manifest_evidence(
            app_line,
            r#"<application android:allowBackup="true" ...>"#.to_string(),
            Some("application.allowBackup".to_string()),
        );
        findings.push(Finding {
            id: compute_finding_id(rule_id, MANIFEST_FILE, ev.line_range, "allowBackup"),
            rule_id: rule_id.to_string(),
            title: format!(
                "Application '{}' allows backup (android:allowBackup=\"true\")",
                meta.package_name
            ),
            category: Category::Storage,
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            summary: "Application data can be backed up via ADB or cloud backup.".to_string(),
            impact: "Local attackers with physical/USB access may extract private SharedPreferences, databases, and tokens from backup archives.".to_string(),
            evidence: vec![ev],
            remediation: Remediation {
                summary: "Set android:allowBackup=\"false\" or define explicit fullBackupContent/dataExtractionRules exclusions.".to_string(),
                severity_justification: "Requires physical or ADB backup access to retrieve private app data.".to_string(),
                code_fix: Some(CodeSnippetFix {
                    language: "xml".to_string(),
                    before: r#"<application android:allowBackup="true">"#.to_string(),
                    after: r#"<application android:allowBackup="false">"#.to_string(),
                }),
                effort: "low".to_string(),
                references: vec!["https://developer.android.com/guide/topics/data/autobackup".to_string()],
            },
            standards: Standards {
                masvs: vec!["MASVS-STORAGE-2".to_string()],
                mastg: vec!["MASTG-TEST-0008".to_string()],
                cwe: vec!["CWE-530".to_string()],
                ..Standards::default()
            },
            cves: Vec::new(),
            reachability: Default::default(),
            sources: vec![TOOL_ID.to_string()],
            tags: vec!["manifest".to_string(), "backup".to_string()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    // 3. android:usesCleartextTraffic="true" (or implicit on targetSdk < 28 without NSC)
    let explicit_cleartext = meta.uses_cleartext_traffic == Some(true);
    let implicit_cleartext = meta.uses_cleartext_traffic.is_none()
        && meta.network_security_config.is_none()
        && meta.target_sdk.is_some_and(|sdk| sdk < 28);
    if explicit_cleartext || implicit_cleartext {
        let rule_id = "manifest.cleartext_traffic";
        let snippet = if explicit_cleartext {
            r#"<application android:usesCleartextTraffic="true" ...>"#.to_string()
        } else {
            format!(
                r#"<uses-sdk android:targetSdkVersion="{}" /> (cleartext allowed by default)"#,
                meta.target_sdk.unwrap_or(0)
            )
        };
        let ev = manifest_evidence(
            app_line,
            snippet,
            Some("application.usesCleartextTraffic".to_string()),
        );
        findings.push(Finding {
            id: compute_finding_id(rule_id, MANIFEST_FILE, ev.line_range, "cleartext"),
            rule_id: rule_id.to_string(),
            title: format!(
                "Cleartext HTTP traffic permitted in '{}'",
                meta.package_name
            ),
            category: Category::Network,
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            summary: "The application allows unencrypted HTTP network traffic.".to_string(),
            impact: "On-path attackers can intercept, inspect, or tamper with credentials, session tokens, and API payloads in transit.".to_string(),
            evidence: vec![ev],
            remediation: Remediation {
                summary: "Set android:usesCleartextTraffic=\"false\" and enforce HTTPS via a Network Security Configuration.".to_string(),
                severity_justification: "Exposes sensitive traffic to interception on untrusted networks.".to_string(),
                code_fix: Some(CodeSnippetFix {
                    language: "xml".to_string(),
                    before: r#"<application android:usesCleartextTraffic="true">"#.to_string(),
                    after: r#"<application android:usesCleartextTraffic="false" android:networkSecurityConfig="@xml/network_security_config">"#.to_string(),
                }),
                effort: "low".to_string(),
                references: vec!["https://developer.android.com/training/articles/security-config".to_string()],
            },
            standards: Standards {
                masvs: vec!["MASVS-NETWORK-1".to_string()],
                mastg: vec!["MASTG-TEST-0019".to_string()],
                cwe: vec!["CWE-319".to_string()],
                ..Standards::default()
            },
            cves: Vec::new(),
            reachability: Default::default(),
            sources: vec![TOOL_ID.to_string()],
            tags: vec!["manifest".to_string(), "network".to_string(), "cleartext".to_string()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    // 4. Exported components without guarding permission
    for pending in components {
        let comp = &pending.component;
        if !comp.exported {
            continue;
        }
        if is_launcher_only_activity(comp) {
            continue;
        }
        let kind_label = match comp.kind {
            ComponentKind::Activity => "activity",
            ComponentKind::ActivityAlias => "activity-alias",
            ComponentKind::Service => "service",
            ComponentKind::Receiver => "receiver",
            ComponentKind::Provider => "provider",
        };
        let guard_perm = comp.permission.as_deref().or_else(|| {
            if comp.kind == ComponentKind::Provider {
                match (
                    comp.read_permission.as_deref(),
                    comp.write_permission.as_deref(),
                ) {
                    (Some(r), Some(_w)) => Some(r),
                    _ => None,
                }
            } else {
                None
            }
        });
        let partial_provider_perm =
            if comp.kind == ComponentKind::Provider && comp.permission.is_none() {
                match (
                    comp.read_permission.as_deref(),
                    comp.write_permission.as_deref(),
                ) {
                    (Some(r), None) => Some(("write", r)),
                    (None, Some(w)) => Some(("read", w)),
                    _ => None,
                }
            } else {
                None
            };
        if let Some(perm_name) = guard_perm {
            let weak_level = perm_defs
                .iter()
                .find(|(name, _, _)| name == perm_name)
                .map(|(_, level, _)| level.as_str())
                .filter(|level| {
                    let ll = level.to_ascii_lowercase();
                    ll == "normal" || ll == "dangerous"
                });
            if let Some(level) = weak_level {
                let ev = manifest_evidence(
                    pending.line,
                    format!(
                        r#"<{kind_label} android:name="{}" android:permission="{perm_name}" /> (protectionLevel={level})"#,
                        comp.name
                    ),
                    Some(comp.name.clone()),
                );
                findings.push(simple_manifest_finding(
                    "manifest.exported_component_weak_permission",
                    format!(
                        "Exported {kind_label} '{}' guarded only by '{level}' permission '{perm_name}'",
                        comp.name
                    ),
                    Category::Components,
                    Severity::Low,
                    ev,
                    "Use a `signature`-level protectionLevel permission or set `android:exported=\"false\"`.",
                    "CWE-926",
                    "MASVS-PLATFORM-1",
                ));
            }
            continue;
        }
        if let Some((missing_op, present_perm)) = partial_provider_perm {
            let ev = manifest_evidence(
                pending.line,
                format!(
                    r#"<provider android:name="{}" android:exported="true" (only one of read/writePermission set: {present_perm}) />"#,
                    comp.name
                ),
                Some(comp.name.clone()),
            );
            findings.push(simple_manifest_finding(
                "manifest.exported_provider_partial_permission",
                format!(
                    "Exported provider '{}' lacks {missing_op}Permission guard",
                    comp.name
                ),
                Category::Components,
                Severity::Medium,
                ev,
                "Guard both `android:readPermission` and `android:writePermission` with signature-level permissions or set `android:exported=\"false\"`.",
                "CWE-926",
                "MASVS-PLATFORM-1",
            ));
            continue;
        }

        let rule_id = "manifest.exported_component_no_permission";
        let kind_label = match comp.kind {
            ComponentKind::Activity => "activity",
            ComponentKind::ActivityAlias => "activity-alias",
            ComponentKind::Service => "service",
            ComponentKind::Receiver => "receiver",
            ComponentKind::Provider => "provider",
        };
        let severity = if comp.kind == ComponentKind::Provider {
            Severity::High
        } else {
            Severity::Medium
        };
        let exported_reason = if comp.exported_explicit {
            "android:exported=\"true\""
        } else {
            "exported implicitly via <intent-filter>"
        };
        let adb_verify = match comp.kind {
            ComponentKind::Activity | ComponentKind::ActivityAlias => {
                format!("adb shell am start -n {}/{}", meta.package_name, comp.name)
            }
            ComponentKind::Receiver => {
                format!(
                    "adb shell am broadcast -n {}/{}",
                    meta.package_name, comp.name
                )
            }
            ComponentKind::Service => {
                format!(
                    "adb shell am startservice -n {}/{}",
                    meta.package_name, comp.name
                )
            }
            ComponentKind::Provider => {
                let auth = comp
                    .authorities
                    .first()
                    .map(String::as_str)
                    .unwrap_or("<authority>");
                format!("adb shell content query --uri content://{auth}/")
            }
        };
        let ev = manifest_evidence(
            pending.line,
            format!(
                r#"<{kind_label} android:name="{}" {exported_reason} />"#,
                comp.name
            ),
            Some(comp.name.clone()),
        );
        findings.push(Finding {
            id: compute_finding_id(rule_id, MANIFEST_FILE, ev.line_range, &comp.name),
            rule_id: rule_id.to_string(),
            title: format!("Exported {kind_label} '{}' has no guarding permission", comp.name),
            category: Category::Components,
            severity,
            confidence: if comp.exported_explicit {
                Confidence::Confirmed
            } else {
                Confidence::High
            },
            summary: format!(
                "The {kind_label} '{}' is exported to other apps without android:permission. Verify: `{adb_verify}`",
                comp.name
            ),
            impact: "Any installed app on the device can invoke this component directly, potentially triggering privileged actions or accessing sensitive data.".to_string(),
            evidence: vec![ev],
            remediation: Remediation {
                summary: format!(
                    "Set android:exported=\"false\" on '{}' if external access is unnecessary, or guard it with a signature-level permission. Quick verify: `{adb_verify}`",
                    comp.name
                ),
                severity_justification: if comp.kind == ComponentKind::Provider {
                    "Unprotected exported ContentProviders directly expose app storage/IPC."
                } else {
                    "Unprotected exported components expand the app IPC attack surface."
                }
                .to_string(),
                code_fix: Some(CodeSnippetFix {
                    language: "xml".to_string(),
                    before: format!(r#"<{kind_label} android:name="{}" android:exported="true" />"#, comp.name),
                    after: format!(r#"<{kind_label} android:name="{}" android:exported="false" />"#, comp.name),
                }),
                effort: "low".to_string(),
                references: vec!["https://developer.android.com/guide/components/intents-filters".to_string()],
            },
            standards: Standards {
                masvs: vec!["MASVS-PLATFORM-1".to_string()],
                mastg: vec!["MASTG-TEST-0028".to_string()],
                cwe: vec!["CWE-926".to_string()],
                ..Standards::default()
            },
            cves: Vec::new(),
            reachability: Default::default(),
            sources: vec![TOOL_ID.to_string()],
            tags: vec!["manifest".to_string(), "ipc".to_string(), "exported".to_string()],
            occurrences: Vec::new(),
            origin: Default::default(),
            origin_reason: String::new(),
        });
    }

    // 5. Dangerous custom permissions
    for (perm_name, level, line) in perm_defs {
        if level.split('|').any(|f| f == "dangerous") {
            let rule_id = "manifest.dangerous_custom_permission";
            let ev = manifest_evidence(
                *line,
                format!(
                    r#"<permission android:name="{perm_name}" android:protectionLevel="{level}" />"#
                ),
                Some(perm_name.clone()),
            );
            findings.push(Finding {
                id: compute_finding_id(rule_id, MANIFEST_FILE, ev.line_range, perm_name),
                rule_id: rule_id.to_string(),
                title: format!(
                    "Custom permission '{}' declared with dangerous protectionLevel",
                    perm_name
                ),
                category: Category::Manifest,
                severity: Severity::Medium,
                confidence: Confidence::High,
                summary: format!(
                    "Custom permission '{}' uses protectionLevel=\"{level}\", allowing third-party apps to request it.",
                    perm_name
                ),
                impact: "Other installed applications may request this custom permission and gain access to protected components or data.".to_string(),
                evidence: vec![ev],
                remediation: Remediation {
                    summary: "Use android:protectionLevel=\"signature\" for permissions meant only for apps signed by the same developer.".to_string(),
                    severity_justification: "Third-party apps can request a dangerous custom permission from users.".to_string(),
                    code_fix: Some(CodeSnippetFix {
                        language: "xml".to_string(),
                        before: format!(r#"<permission android:name="{perm_name}" android:protectionLevel="dangerous" />"#),
                        after: format!(r#"<permission android:name="{perm_name}" android:protectionLevel="signature" />"#),
                    }),
                    effort: "low".to_string(),
                    references: vec!["https://developer.android.com/guide/topics/manifest/permission-element".to_string()],
                },
                standards: Standards {
                    masvs: vec!["MASVS-PLATFORM-1".to_string()],
                    mastg: vec!["MASTG-TEST-0028".to_string()],
                    cwe: vec!["CWE-732".to_string()],
                    ..Standards::default()
                },
                cves: Vec::new(),
                reachability: Default::default(),
                sources: vec![TOOL_ID.to_string()],
                tags: vec!["manifest".to_string(), "permission".to_string()],
                occurrences: Vec::new(),
                origin: Default::default(),
                origin_reason: String::new(),
            });
        }
    }

    findings
}

#[allow(clippy::too_many_arguments)]
fn simple_manifest_finding(
    rule_id: &str,
    title: String,
    category: Category,
    severity: Severity,
    ev: Evidence,
    remediation_summary: &str,
    cwe: &str,
    masvs: &str,
) -> Finding {
    Finding {
        id: compute_finding_id(rule_id, MANIFEST_FILE, ev.line_range, &title),
        rule_id: rule_id.to_string(),
        title: title.clone(),
        category,
        severity,
        confidence: Confidence::Confirmed,
        summary: title,
        impact: "Increases the application's manifest-level attack surface or data exposure."
            .to_string(),
        evidence: vec![ev],
        remediation: Remediation {
            summary: remediation_summary.to_string(),
            severity_justification: "Directly observed in AndroidManifest.xml.".to_string(),
            code_fix: None,
            effort: "low".to_string(),
            references: Vec::new(),
        },
        standards: Standards {
            masvs: vec![masvs.to_string()],
            mastg: Vec::new(),
            cwe: vec![cwe.to_string()],
            ..Standards::default()
        },
        cves: Vec::new(),
        reachability: Default::default(),
        sources: vec![TOOL_ID.to_string()],
        tags: vec!["manifest".to_string()],
        occurrences: Vec::new(),
        origin: starcy_model::Origin::FirstParty,
        origin_reason: "App-level configuration file 'androidmanifest.xml'".to_string(),
    }
}

/// Scans `res/xml/*paths*.xml` (and `.aab` `base/res/xml/*paths*.xml`) for overly broad
/// `FileProvider` declarations (`<root-path>` or `<external-path>`). Handles both plain XML
/// and compiled binary AXML.
pub fn scan_fileprovider_paths(extracted_dir: &Path) -> Vec<Finding> {
    let mut xml_dirs = vec![
        extracted_dir.join("res/xml"),
        extracted_dir.join("base/res/xml"),
    ];
    xml_dirs.retain(|d| d.is_dir());
    if xml_dirs.is_empty() {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let mut seen_names = std::collections::BTreeSet::new();
    for xml_dir in xml_dirs {
        let Ok(entries) = fs::read_dir(&xml_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = fname.to_ascii_lowercase();
            if !lower.ends_with(".xml") || !lower.contains("path") {
                continue;
            }
            if !seen_names.insert(lower) {
                continue;
            }
            let Ok(content) = read_android_xml_file(&path) else {
                continue;
            };
            let rel = format!("res/xml/{fname}");
            for tag in ["<root-path", "<external-path"] {
                if content.contains(tag) {
                    let rule_id = "manifest.fileprovider_broad_path";
                    let title = format!("Overly broad FileProvider path ({tag}>) in {rel}");
                    let id = compute_finding_id(rule_id, &rel, None, tag);
                    findings.push(Finding {
                        id,
                        rule_id: rule_id.to_string(),
                        title: title.clone(),
                        category: Category::Storage,
                        severity: Severity::Medium,
                        confidence: Confidence::High,
                        summary: title,
                        impact: "Allows temporary URI grants to expose broad filesystem locations outside app-private storage.".to_string(),
                        evidence: vec![Evidence {
                            file: rel.clone(),
                            line_range: None,
                            snippet: format!("{tag} ... />"),
                            tool: TOOL_ID.to_string(),
                            jadx_link: None,
                            symbol: Some(tag.to_string()),
                        }],
                        remediation: Remediation {
                            summary: "Replace `<root-path>` / `<external-path>` with narrow `<files-path>` or `<cache-path>` subdirectories.".to_string(),
                            severity_justification: "Broad FileProvider roots expand risk of arbitrary file disclosure via intent URI grants.".to_string(),
                            code_fix: None,
                            effort: "low".to_string(),
                            references: vec!["https://developer.android.com/reference/androidx/core/content/FileProvider".to_string()],
                        },
                        standards: Standards {
                            masvs: vec!["MASVS-STORAGE-2".to_string()],
                            mastg: Vec::new(),
                            cwe: vec!["CWE-22".to_string()],
                            ..Standards::default()
                        },
                        cves: Vec::new(),
                        reachability: Default::default(),
                        sources: vec![TOOL_ID.to_string()],
                        tags: vec!["manifest".to_string(), "fileprovider".to_string()],
                        occurrences: Vec::new(),
                        origin: starcy_model::Origin::FirstParty,
                        origin_reason: format!("App-level configuration file '{rel}'"),
                    });
                }
            }
        }
    }
    findings
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod wp6_tests {
    use super::*;

    #[test]
    fn emits_adb_verify_and_api31_manifest_findings_wp6() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34" />
  <uses-permission android:name="android.permission.QUERY_ALL_PACKAGES" />
  <application android:testOnly="true" android:requestLegacyExternalStorage="true">
    <activity android:name=".SyncActivity" android:exported="true" android:launchMode="singleTask" android:taskAffinity="com.other" />
    <provider android:name=".LeakProvider" android:authorities="com.example.app.leak" android:exported="true" android:grantUriPermissions="true" />
  </application>
</manifest>"#;
        let parsed = parse_manifest_bytes(xml.as_bytes()).expect("valid xml");
        let rules: Vec<&str> = parsed.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(rules.contains(&"manifest.exported_component_no_permission"));
        assert!(rules.contains(&"manifest.missing_data_extraction_rules"));
        assert!(rules.contains(&"manifest.test_only"));
        assert!(rules.contains(&"manifest.legacy_external_storage"));
        assert!(rules.contains(&"manifest.task_hijack"));
        assert!(rules.contains(&"manifest.query_all_packages"));
        assert!(rules.contains(&"manifest.provider_grant_uri_permissions"));
        assert!(parsed.findings.iter().any(|f| {
            f.rule_id == "manifest.exported_component_no_permission"
                && f.remediation.summary.contains("adb shell am start -n")
        }));
        assert!(parsed.findings.iter().any(|f| {
            f.rule_id == "manifest.exported_component_no_permission"
                && f.remediation.summary.contains("adb shell content query")
        }));
    }

    #[test]
    fn detects_broad_fileprovider_paths_wp6() {
        let dir = tempfile::tempdir().expect("tempdir");
        let xml_dir = dir.path().join("res/xml");
        fs::create_dir_all(&xml_dir).expect("mkdir");
        fs::write(
            xml_dir.join("file_paths.xml"),
            r#"<paths><root-path name="root" path="." /><external-path name="ext" path="." /></paths>"#,
        )
        .expect("write");
        let findings = scan_fileprovider_paths(dir.path());
        assert_eq!(findings.len(), 2);
        assert!(findings
            .iter()
            .all(|f| f.rule_id == "manifest.fileprovider_broad_path"));
    }
}
