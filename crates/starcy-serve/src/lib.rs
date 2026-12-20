//! Local loopback server, JADX launcher, and Windows `starcy://` protocol
//! handler for the Starcy Android static-analysis engine.

pub mod error;
pub mod jadx_open;
pub mod server;

pub use error::ServeError;
pub use jadx_open::{
    build_reg_commands, detect_jadx_gui_caps, format_clipboard_ref, open_in_jadx,
    parse_jadx_help_caps, register_starcy_protocol, resolve_jadx_target, validate_fqcn,
    validate_scan_id, JadxGuiCaps, OpenResult, StarcyUri,
};
pub use server::{
    generate_session_token, serve_scan_dir, start_server, ServerHandle, SESSION_TOKEN_HEADER,
};
