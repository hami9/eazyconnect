use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use eazyconnect_client::NodeEvent;
use eazyconnect_core::{DiscoveredMaster, PeerIdentity, DEFAULT_DISCOVERY_PORT};
use eazyconnect_hw::SystemHardwareReport;
use egui::{Color32, Pos2, Rect, Sense, Stroke, TextureHandle, Vec2};

use crate::theme::ThemePalette;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppScreen {
    Onboarding,
    Chat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsSection {
    Account,
    Theme,
    Connection,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Online,
    Reconnecting { attempt: u32 },
}

#[derive(Clone)]
pub struct FileAttachment {
    pub filename: String,
    pub size_bytes: u64,
    pub bytes: Vec<u8>,
    pub preview: Option<TextureHandle>,
}

#[derive(Clone)]
pub struct ChatMessage {
    pub sender: String,
    pub text: String,
    pub timestamp: String,
    pub outgoing: bool,
    pub attachment: Option<FileAttachment>,
}

#[derive(Default)]
pub struct PeerConversation {
    pub messages: Vec<ChatMessage>,
    pub paired: bool,
    pub pairing_in_flight: bool,
    pub safety_code: Option<String>,
    pub unread: u32,
}

#[derive(Debug, Clone)]
pub struct TransferProgress {
    pub filename: String,
    pub completed: u32,
    pub total: u32,
    pub outgoing: bool,
}

/// Responsive layout breakpoints computed dynamically from current viewport width.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LayoutMetrics {
    pub is_narrow: bool,
    pub sidebar_width: f32,
}

pub fn compute_layout_metrics(viewport_width: f32) -> LayoutMetrics {
    if viewport_width < 660.0 {
        LayoutMetrics {
            is_narrow: true,
            sidebar_width: viewport_width,
        }
    } else if viewport_width < 880.0 {
        LayoutMetrics {
            is_narrow: false,
            sidebar_width: (viewport_width * 0.27).clamp(190.0, 224.0),
        }
    } else {
        LayoutMetrics {
            is_narrow: false,
            sidebar_width: (viewport_width * 0.24).clamp(230.0, 272.0),
        }
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    let b = bytes as f64;
    if b >= MB {
        format!("{:.2} MiB", b / MB)
    } else if b >= KB {
        format!("{:.1} KiB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub enum OutgoingWork {
    Text(String),
    File { filename: String, bytes: Vec<u8> },
}

#[derive(Debug)]
pub enum UiEvent {
    DiscoveryDone(Vec<DiscoveredMaster>),
    HardwareChecked(SystemHardwareReport),
    AutoConnectOk {
        attempt: u64,
        request_config: eazyconnect_core::ClientConfig,
        sealed_token: Option<(String, String)>,
        peers: Vec<PeerIdentity>,
    },
    AutoConnectFailed(u64, String),
    LoginOk {
        attempt: u64,
        username: String,
        role: String,
        sealed_token: String,
        request_config: eazyconnect_core::ClientConfig,
    },
    UserCreated(String),
    FileTransferProgress {
        filename: String,
        completed: u32,
        total: u32,
    },
    FileTransferSent {
        peer: String,
        filename: String,
        bytes: Vec<u8>,
    },
    Notice {
        msg: String,
        is_error: bool,
    },
    NodeEvent(u64, NodeEvent),
    DisconnectedCleanly(u64),
}

/// Normalizes user-entered server addresses (`192.168.1.10`, `192.168.1.10:8000`, `https://...`).
pub fn normalize_server_url(raw: &str, insecure_http: bool) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    let has_scheme = trimmed.starts_with("https://")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("wss://")
        || trimmed.starts_with("ws://");
    let with_scheme = if has_scheme {
        trimmed
            .replacen("wss://", "https://", 1)
            .replacen("ws://", "http://", 1)
    } else if insecure_http {
        format!("http://{trimmed}")
    } else {
        format!("https://{trimmed}")
    };

    if let Some((scheme, rest)) = with_scheme.split_once("://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        let has_port = if let Some(idx) = authority.rfind(']') {
            authority[idx..].contains(':')
        } else {
            authority.contains(':')
        };
        if has_port {
            with_scheme
        } else {
            format!("{scheme}://{authority}:8000")
        }
    } else {
        with_scheme
    }
}

/// Accept discovery addresses only for an independently pinned certificate.
pub fn verified_discovery_url<'a>(
    server: &DiscoveredMaster,
    url: &'a str,
    trusted_pin: &str,
) -> Result<&'a str, &'static str> {
    use eazyconnect_core::parse_sha256_pin_hex;

    let pin = parse_sha256_pin_hex(trusted_pin).map_err(|_| {
        "Enter the TLS fingerprint from the master console to select a discovered address. For a CA-signed server, enter its verified address directly."
    })?;
    let advertised = server
        .tls_cert_sha256_hex
        .as_deref()
        .and_then(|value| parse_sha256_pin_hex(value).ok());
    if !server.signature_valid
        || !server.https
        || !url.starts_with("https://")
        || (url != server.url && !server.alternate_urls.iter().any(|alt| alt == url))
        || advertised != Some(pin)
    {
        return Err("Discovery does not match the trusted master. Check the address and fingerprint with your administrator.");
    }
    Ok(url)
}

pub fn broadcast_discovery_target() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), DEFAULT_DISCOVERY_PORT)
}

pub fn initials_for(name: &str) -> String {
    let parts: Vec<&str> = name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() >= 2 {
        let a = parts[0].chars().next().unwrap_or('?');
        let b = parts[1].chars().next().unwrap_or('?');
        format!("{}{}", a.to_ascii_uppercase(), b.to_ascii_uppercase())
    } else {
        let mut chars = name.chars().filter(|c| c.is_alphanumeric());
        let a = chars.next().unwrap_or('?').to_ascii_uppercase();
        let b = chars.next().map(|c| c.to_ascii_uppercase());
        match b {
            Some(c) => format!("{a}{c}"),
            None => a.to_string(),
        }
    }
}

pub fn avatar_color_for(id: &str) -> Color32 {
    const PALETTE: &[Color32] = &[
        Color32::from_rgb(0, 184, 194),   // Teal Cyan
        Color32::from_rgb(31, 222, 132),  // Neon Mint Green
        Color32::from_rgb(14, 165, 233),  // Sky Cyan
        Color32::from_rgb(16, 185, 129),  // Emerald
        Color32::from_rgb(240, 178, 50),  // Amber
        Color32::from_rgb(56, 189, 248),  // Ice Cyan
    ];
    let hash = id
        .bytes()
        .fold(0usize, |acc, b| acc.wrapping_mul(31).wrapping_add(usize::from(b)));
    PALETTE[hash % PALETTE.len()]
}

pub fn format_time_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mins_today = (secs / 60) % (24 * 60);
    format!("{:02}:{:02}", mins_today / 60, mins_today % 60)
}

/// Draws a circular Discord-style avatar with optional image texture and bottom-right status dot.
pub fn paint_avatar(
    ui: &mut egui::Ui,
    size: f32,
    id_seed: &str,
    display_name: &str,
    status_dot: Option<Color32>,
    ring_bg: Color32,
    tex: Option<&TextureHandle>,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let painter = ui.painter();
    let center = rect.center();
    let radius = size * 0.5;

    if let Some(handle) = tex {
        painter.image(
            handle.id(),
            rect,
            Rect::from_min_max(Pos2::new(0.0, 0.0), Pos2::new(1.0, 1.0)),
            Color32::WHITE,
        );
        painter.circle_stroke(center, radius, Stroke::new(2.0, ring_bg));
    } else {
        painter.circle_filled(center, radius, avatar_color_for(id_seed));
        let label = initials_for(if display_name.is_empty() {
            id_seed
        } else {
            display_name
        });
        painter.text(
            center,
            egui::Align2::CENTER_CENTER,
            label,
            egui::FontId::proportional((size * 0.38).max(10.0)),
            Color32::WHITE,
        );
    }

    if let Some(dot_color) = status_dot {
        let dot_r = (size * 0.17).clamp(4.0, 7.0);
        let dot_center = Pos2::new(rect.right() - dot_r * 0.85, rect.bottom() - dot_r * 0.85);
        painter.circle_filled(dot_center, dot_r + 2.0, ring_bg);
        painter.circle_filled(dot_center, dot_r, dot_color);
    }
    resp
}

pub fn status_pill(ui: &mut egui::Ui, pal: &ThemePalette, label: &str, color: Color32) {
    egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(
            color.r(),
            color.g(),
            color.b(),
            28,
        ))
        .stroke(Stroke::new(1.0, color))
        .corner_radius(egui::CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new(label)
                    .size(11.5)
                    .strong()
                    .color(if pal.is_dark { color } else { pal.text_primary }),
            );
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_server_url_adds_defaults_cleanly() {
        assert_eq!(
            normalize_server_url("192.168.1.50", false),
            "https://192.168.1.50:8000"
        );
        assert_eq!(
            normalize_server_url("10.188.97.223:8443/", false),
            "https://10.188.97.223:8443"
        );
        assert_eq!(
            normalize_server_url("wss://relay.local:9000", false),
            "https://relay.local:9000"
        );
        assert_eq!(
            normalize_server_url("127.0.0.1:8080", true),
            "http://127.0.0.1:8080"
        );
    }

    #[test]
    fn discovery_requires_an_independent_pin_for_every_endpoint() {
        let pin = "ab".repeat(32);
        let mut server = DiscoveredMaster {
            url: "https://lan:8000".into(),
            host: "lan".into(),
            port: 8000,
            https: true,
            source_ip: "127.0.0.1".into(),
            tls_cert_sha256_hex: Some(pin.clone()),
            master_ed25519_pub_hex: String::new(),
            signature_valid: true,
            alternate_urls: vec!["https://vpn:8000".into(), "http://lan:8000".into()],
        };
        for url in [&server.url, &server.alternate_urls[0]] {
            assert!(verified_discovery_url(&server, url, "").is_err());
            assert!(verified_discovery_url(&server, url, &"cd".repeat(32)).is_err());
            assert_eq!(
                verified_discovery_url(&server, url, &pin.to_uppercase()),
                Ok(url.as_str())
            );
        }
        assert!(verified_discovery_url(&server, &server.alternate_urls[1], &pin).is_err());
        assert!(verified_discovery_url(&server, "https://other:8000", &pin).is_err());
        server.signature_valid = false;
        assert!(verified_discovery_url(&server, &server.url, &pin).is_err());
    }

    #[test]
    fn test_initials_for_formats_names() {
        assert_eq!(initials_for("Alice Bob"), "AB");
        assert_eq!(initials_for("hami"), "HA");
        assert_eq!(initials_for("x"), "X");
    }

    #[test]
    fn test_responsive_layout_metrics_adapt_to_width() {
        let narrow = compute_layout_metrics(520.0);
        assert!(narrow.is_narrow);

        let compact = compute_layout_metrics(760.0);
        assert!(!compact.is_narrow);

        let desktop = compute_layout_metrics(1200.0);
        assert!(!desktop.is_narrow);
    }
}
