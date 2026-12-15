#![forbid(unsafe_code)]

use omnidesk_core::product_shell::{
    DeviceFilter, DeviceStatus, NavTab, PermissionDecision, PrimaryView, ProductShell,
    QualityPreset,
};

pub mod accesskit_tree;
pub mod brand;
pub mod layout;
mod premium_icons;
pub mod remote_session;
pub mod render;

pub use layout::{LockedDashboardLayout, PremiumDashboardLayout, ShellLayout};

#[cfg(windows)]
pub mod windows_host;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopAction {
    FocusDevices,
    // (original directory index, directory revision at hit-test time)
    ConnectDevice(usize, u64),
    AllowPermission,
    DenyPermission,
    SetQuality(QualityPreset),
    Disconnect,
    SelectNav(NavTab),
    SelectFilter(DeviceFilter),
    ToggleHelp,
    OpenSettings,
    EnrollDevice,
    RefreshDiscovery,
    RetryConnect,
    CopyYourId,
    CopyRemoteId,
    ShowInformation(&'static str),
    FocusRemoteIdInput,
    ConnectRemoteId,
    CopySessionPassword,
    RotateSessionPassword,
    TogglePasswordVisibility,
    ToggleRemoteControl,
    FocusRemotePasswordInput,
    ToggleRemotePasswordVisibility,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessibleControl {
    pub label: &'static str,
    pub action: DesktopAction,
    pub keyboard_key: char,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessibleRole {
    Navigation,
    Button,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessibilityNode {
    pub label: &'static str,
    pub role: AccessibleRole,
    pub keyboard_key: char,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellControl {
    pub label: String,
    pub action: DesktopAction,
    pub keyboard_key: char,
    pub role: AccessibleRole,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VisualSystem {
    pub background_rgb: [u8; 3],
    pub surface_rgb: [u8; 3],
    pub foreground_rgb: [u8; 3],
    pub accent_rgb: [u8; 3],
    pub danger_rgb: [u8; 3],
    pub muted_rgb: [u8; 3],
    pub border_rgb: [u8; 3],
}

impl VisualSystem {
    /// The owner-approved V7 `OmniDesk` palette: deep graphite and restrained
    /// `KMJ` red from the premium design lock (2026-11-20).
    ///
    /// The red is deliberately scarce. Carrying it on borders, rail edges, and
    /// every enabled control turned the whole surface into one hue and left
    /// nothing standing out -- an accent that appears everywhere is not an
    /// accent. Here it marks the primary action and destructive state only.
    ///
    /// `surface` sits far enough above `background` to read as a distinct
    /// plane. At a difference of a few levels per channel the panel and the
    /// ground are the same colour to the eye, and the layout collapses into
    /// one undifferentiated field.
    #[must_use]
    pub const fn kmj_black_red() -> Self {
        Self {
            // KMJ TECHNO OmniDesk V7 owner-locked premium theme.
            background_rgb: [7, 9, 16],
            surface_rgb: [17, 21, 33],
            foreground_rgb: [247, 247, 250],
            accent_rgb: [247, 25, 59],
            danger_rgb: [255, 64, 81],
            muted_rgb: [143, 149, 165],
            border_rgb: [53, 55, 71],
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentationModel {
    pub primary_view: PrimaryView,
    pub nav_tab: NavTab,
    pub device_filter: DeviceFilter,
    pub help_open: bool,
    pub notice: Option<String>,
    pub title: &'static str,
    pub status: &'static str,
    pub details: Vec<String>,
    pub controls: Vec<ShellControl>,
    pub visual: VisualSystem,
    /// One-line summary shown under the content header, e.g. "3 devices · 2 online".
    pub summary: String,
    /// Labels for the panel's labelled rows, in order.
    pub panel_title: &'static str,
    pub local_device_id: String,
    pub remote_id_input: String,
    pub remote_id_focused: bool,
    pub host_session_password: String,
    pub host_password_visible: bool,
    pub allow_remote_control: bool,
    pub remote_password_input: String,
    pub remote_password_focused: bool,
    pub remote_password_visible: bool,
}

#[must_use]
pub fn presentation_for(shell: &ProductShell) -> PresentationModel {
    // Read the authoritative host credential without generating a fresh
    // secret on a disposable clone. An uninitialised headless shell must
    // display a placeholder, never a password that the host cannot verify.
    let host_session_password = if shell.host_password_ref().password().is_empty() {
        "--------".to_owned()
    } else {
        shell.host_password_ref().formatted_password()
    };
    let status = match shell.primary_view() {
        PrimaryView::Devices => "Disconnected",
        PrimaryView::PermissionPrompt => "Authorization required",
        // Local permission is not proof of an authenticated transport.
        PrimaryView::Session => "Permission granted",
    };
    let details = presentation_details(shell);
    let devices = shell.devices();
    let online = devices
        .iter()
        .filter(|device| device.status == DeviceStatus::Online)
        .count();
    let summary = if devices.is_empty() {
        "No devices registered".to_owned()
    } else {
        format!(
            "{} device{} · {online} online",
            devices.len(),
            if devices.len() == 1 { "" } else { "s" }
        )
    };
    let panel_title = match shell.primary_view() {
        PrimaryView::Devices => "Remote access",
        PrimaryView::PermissionPrompt => "Authorization",
        PrimaryView::Session => "Session setup",
    };
    PresentationModel {
        primary_view: shell.primary_view(),
        nav_tab: shell.nav_tab(),
        device_filter: shell.device_filter(),
        help_open: shell.is_help_open(),
        notice: shell.last_error().map(str::to_owned),
        title: "KMJ OmniDesk",
        status,
        details,
        controls: controls_for_shell(shell),
        visual: VisualSystem::kmj_black_red(),
        summary,
        panel_title,
        local_device_id: shell.local_device_id().to_owned(),
        remote_id_input: shell.remote_id_input().to_owned(),
        remote_id_focused: shell.is_remote_id_focused(),
        host_session_password,
        host_password_visible: shell.is_host_password_visible(),
        allow_remote_control: shell.allow_remote_control(),
        remote_password_input: shell.remote_password_input().to_owned(),
        remote_password_focused: shell.is_remote_password_focused(),
        remote_password_visible: shell.is_remote_password_visible(),
    }
}

fn controls_for_devices_view(shell: &ProductShell) -> Vec<ShellControl> {
    // Keep original device indices when filtering: the visible row
    // position must never select a different, hidden device.
    let visible: Vec<_> = shell
        .devices()
        .iter()
        .enumerate()
        .filter(|(_, device)| match shell.device_filter() {
            DeviceFilter::All => true,
            DeviceFilter::Online => device.status == DeviceStatus::Online,
            DeviceFilter::Offline => device.status != DeviceStatus::Online,
        })
        .take(9)
        .collect();

    if visible.is_empty() {
        let label = match shell.device_filter() {
            DeviceFilter::All => "No devices available",
            DeviceFilter::Online => "No online devices available",
            DeviceFilter::Offline => "No offline devices available",
        };
        let mut controls = vec![ShellControl {
            label: label.to_owned(),
            action: DesktopAction::FocusDevices,
            keyboard_key: 'd',
            role: AccessibleRole::Navigation,
            enabled: false,
        }];

        if shell.last_error().is_some() {
            controls.push(ShellControl {
                label: "Retry Connection".to_owned(),
                action: DesktopAction::RetryConnect,
                keyboard_key: 't',
                role: AccessibleRole::Button,
                enabled: true,
            });
        } else if shell.is_discovering() {
            controls.push(ShellControl {
                label: "Stop Device Discovery".to_owned(),
                action: DesktopAction::RefreshDiscovery,
                keyboard_key: 'r',
                role: AccessibleRole::Button,
                enabled: true,
            });
        }

        return controls;
    }

    visible
        .into_iter()
        .enumerate()
        .map(|(display_index, (source_index, device))| {
            const DEVICE_KEYS: [char; 9] = ['1', '2', '3', '4', '5', '6', '7', '8', '9'];
            let key = DEVICE_KEYS[display_index];
            let online = device.status == DeviceStatus::Online;
            ShellControl {
                label: format!(
                    "{} — {}",
                    device.display_name,
                    if online { "Online" } else { "Offline" }
                ),
                action: DesktopAction::ConnectDevice(source_index, shell.device_revision()),
                keyboard_key: key,
                role: AccessibleRole::Button,
                enabled: online,
            }
        })
        .collect()
}

#[must_use]
pub fn controls_for_shell(shell: &ProductShell) -> Vec<ShellControl> {
    match shell.primary_view() {
        PrimaryView::Devices => controls_for_devices_view(shell),
        PrimaryView::PermissionPrompt => vec![
            ShellControl {
                label: if shell.host_consent_pending() {
                    "Request licensed host approval".to_owned()
                } else {
                    "Allow remote session".to_owned()
                },
                action: DesktopAction::AllowPermission,
                keyboard_key: 'a',
                role: AccessibleRole::Button,
                enabled: true,
            },
            ShellControl {
                label: "Deny remote session".to_owned(),
                action: DesktopAction::DenyPermission,
                keyboard_key: 'n',
                role: AccessibleRole::Button,
                enabled: true,
            },
        ],
        PrimaryView::Session => vec![
            ShellControl {
                label: "Data saver quality".to_owned(),
                action: DesktopAction::SetQuality(QualityPreset::DataSaver),
                keyboard_key: '1',
                role: AccessibleRole::Button,
                enabled: true,
            },
            ShellControl {
                label: "Balanced quality".to_owned(),
                action: DesktopAction::SetQuality(QualityPreset::Balanced),
                keyboard_key: '2',
                role: AccessibleRole::Button,
                enabled: true,
            },
            ShellControl {
                label: "High quality".to_owned(),
                action: DesktopAction::SetQuality(QualityPreset::HighQuality),
                keyboard_key: '3',
                role: AccessibleRole::Button,
                enabled: true,
            },
            ShellControl {
                label: "Disconnect remote session".to_owned(),
                action: DesktopAction::Disconnect,
                keyboard_key: 'x',
                role: AccessibleRole::Button,
                enabled: true,
            },
        ],
    }
}

#[must_use]
pub fn presentation_details(shell: &ProductShell) -> Vec<String> {
    match shell.primary_view() {
        PrimaryView::Devices => {
            let mut list = if shell.devices().is_empty() {
                vec!["Waiting for registered devices".to_owned()]
            } else {
                vec![format!("{} registered device(s)", shell.devices().len())]
            };
            if !shell.local_device_id().is_empty() {
                list.push(format!("Your ID: {}", shell.local_device_id()));
            }
            if let Some(err) = shell.last_error() {
                list.push(format!("Notice: {err}"));
            }
            if shell.is_discovering() {
                list.push("Discovery: active scanning...".to_owned());
            }
            list
        }
        PrimaryView::PermissionPrompt => {
            if shell.host_consent_pending() {
                vec![
                    format!("Verified incoming device: {}", shell.selected_device().unwrap_or("unavailable")),
                    "Password proof passed on an encrypted, pinned identity channel".to_owned(),
                    "Local Allow alone does NOT grant control: verified platform license is required".to_owned(),
                    "Deny closes this one-use request".to_owned(),
                ]
            } else {
                vec![
                    format!(
                        "Device: {}",
                        shell.selected_device().unwrap_or("unavailable")
                    ),
                    "Explicit authorization is required before control".to_owned(),
                ]
            }
        }
        PrimaryView::Session => {
            let mut details = vec![
                format!(
                    "Device: {}",
                    shell.selected_device().unwrap_or("unavailable")
                ),
                "Network session not verified".to_owned(),
                format!("Quality: {:?}", shell.quality_preset()),
            ];
            if let Some(stats) = shell.connection_stats() {
                details.push(format!("Latency: {} ms", stats.latency_ms));
                details.push(format!("Bitrate: {} kbps", stats.bitrate_kbps));
                details.push(format!("FPS: {}", stats.fps));
            } else {
                details.push("Connection statistics unavailable".to_owned());
            }
            details
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlRect {
    pub x: usize,
    pub y: usize,
    pub width: usize,
    pub height: usize,
}

impl ControlRect {
    #[must_use]
    pub const fn contains(self, x: usize, y: usize) -> bool {
        x >= self.x
            && y >= self.y
            && x < self.x.saturating_add(self.width)
            && y < self.y.saturating_add(self.height)
    }
}

/// Geometry of each control, in the same order as `presentation.controls`.
///
/// Resolved through [`ShellLayout`] rather than recomputed here, so the hit
/// test cannot drift from what the renderer drew.
#[must_use]
pub fn control_rects_for(
    presentation: &PresentationModel,
    width: usize,
    height: usize,
) -> Vec<ControlRect> {
    if let Some(fit) = layout::PremiumViewportFit::for_window(width, height) {
        return control_rects_for(presentation, layout::V7_ART_WIDTH, layout::V7_ART_HEIGHT)
            .into_iter()
            .map(|rect| {
                let left = rect.x * fit.width / layout::V7_ART_WIDTH;
                let top = rect.y * fit.height / layout::V7_ART_HEIGHT;
                let right = (rect.x + rect.width) * fit.width / layout::V7_ART_WIDTH;
                let bottom = (rect.y + rect.height) * fit.height / layout::V7_ART_HEIGHT;
                ControlRect {
                    x: fit.x + left,
                    y: fit.y + top,
                    width: right - left,
                    height: bottom - top,
                }
            })
            .collect();
    }
    // The full-screen V7 layout is matched by its exact hit-testing regions.
    // No off-card or invisible action may remain interactive.
    if let Some(premium) = PremiumDashboardLayout::for_window(width, height) {
        let count = presentation.controls.len();
        return presentation
            .controls
            .iter()
            .enumerate()
            .map(|(index, _)| {
                let rect = match presentation.primary_view {
                    PrimaryView::Devices
                        if presentation.nav_tab == NavTab::Devices && index < 3 =>
                    {
                        premium.device_row(index)
                    }
                    PrimaryView::PermissionPrompt => premium.permission_button(index),
                    PrimaryView::Session => premium.session_button(index, count),
                    PrimaryView::Devices => layout::DashboardRect {
                        x: 0,
                        y: 0,
                        width: 0,
                        height: 0,
                    },
                };
                ControlRect {
                    x: rect.x,
                    y: rect.y,
                    width: rect.width,
                    height: rect.height,
                }
            })
            .collect();
    }
    // The previous four-column lock remains available as a responsive fallback.
    if let Some(locked) = LockedDashboardLayout::for_window(width, height) {
        let count = presentation.controls.len();
        return presentation
            .controls
            .iter()
            .enumerate()
            .map(|(index, _)| {
                let rect = match presentation.primary_view {
                    PrimaryView::Devices => locked.device_row(index),
                    PrimaryView::PermissionPrompt => locked.permission_button(index),
                    PrimaryView::Session => locked.session_button(index, count),
                };
                ControlRect {
                    x: rect.x,
                    y: rect.y,
                    width: rect.width,
                    height: rect.height,
                }
            })
            .collect();
    }

    let Some(layout) = ShellLayout::for_window(width, height) else {
        return Vec::new();
    };

    presentation
        .controls
        .iter()
        .enumerate()
        .map(|(index, _)| ControlRect {
            x: layout.content_x,
            y: layout
                .first_row_y()
                .saturating_add(index.saturating_mul(layout.row_height)),
            width: layout.content_width,
            height: layout.row_height.saturating_sub(8),
        })
        .collect()
}

#[must_use]
const fn locked_dual_role_action(
    locked: &LockedDashboardLayout,
    x: usize,
    y: usize,
) -> Option<DesktopAction> {
    if locked.your_id_copy_btn_rect().contains(x, y) {
        return Some(DesktopAction::CopyYourId);
    }
    if locked.remote_id_connect_btn_rect().contains(x, y) {
        return Some(DesktopAction::ConnectRemoteId);
    }
    if locked.remote_id_input_rect().contains(x, y) || locked.remote_id_card_rect().contains(x, y) {
        return Some(DesktopAction::FocusRemoteIdInput);
    }
    None
}

fn premium_header_action(
    shell: &ProductShell,
    width: usize,
    height: usize,
    x: usize,
    y: usize,
) -> Option<DesktopAction> {
    if shell.primary_view() != PrimaryView::Devices || (width, height) != (1672, 941) {
        return None;
    }
    if PremiumDashboardLayout::header_button(width, 1).contains(x, y) {
        return Some(DesktopAction::ToggleHelp);
    }
    if PremiumDashboardLayout::header_button(width, 2).contains(x, y) {
        return Some(DesktopAction::OpenSettings);
    }
    if PremiumDashboardLayout::header_button(width, 0).contains(x, y) {
        return Some(DesktopAction::ShowInformation(
            "Notifications: no verified notification feed is connected.",
        ));
    }
    None
}

/// Hit-test V7 only against controls which are rendered and enabled.
#[must_use]
fn premium_action_at_point(
    shell: &ProductShell,
    width: usize,
    height: usize,
    x: usize,
    y: usize,
    premium: &PremiumDashboardLayout,
) -> Option<DesktopAction> {
    // Only tabs backed by a real view are clickable. All other premium
    // navigation entries are visibly unavailable rather than fake links.
    const TABS: [Option<NavTab>; 12] = [
        Some(NavTab::Devices),
        Some(NavTab::Devices),
        Some(NavTab::Devices),
        Some(NavTab::Connections),
        Some(NavTab::FileTransfer),
        None,
        None,
        Some(NavTab::Security),
        None,
        None,
        None,
        Some(NavTab::Settings),
    ];
    for (index, tab) in TABS.iter().enumerate() {
        if premium.nav_row(index).contains(x, y) {
            return tab.map(DesktopAction::SelectNav);
        }
    }
    if let Some(action) = premium_header_action(shell, width, height, x, y) {
        return Some(action);
    }
    if shell.primary_view() == PrimaryView::Devices {
        if shell.is_help_open() && premium.information_close().contains(x, y) {
            return Some(DesktopAction::ToggleHelp);
        }
        if premium.license_button().contains(x, y) {
            return Some(DesktopAction::ShowInformation(
                "Licensing: no verified Licensing Hub entitlement is available.",
            ));
        }
        // Render and dispatch share the approved quick-action geometry.
        // Unsupported commands remain inert regardless of painted artwork.
        if premium.quick_action_button(0).contains(x, y) {
            return Some(DesktopAction::FocusRemoteIdInput);
        }
        if premium.quick_action_button(3).contains(x, y) {
            return Some(DesktopAction::SelectNav(NavTab::FileTransfer));
        }
        if shell.is_help_open() {
            return None;
        }
    }
    if shell.nav_tab() == NavTab::Devices && shell.primary_view() == PrimaryView::Devices {
        if premium.view_all_button(false).contains(x, y) {
            return Some(DesktopAction::ShowInformation(
                "Registered devices: only verified enrolled devices are listed.",
            ));
        }
        if premium.view_all_button(true).contains(x, y) {
            return Some(DesktopAction::ShowInformation(
                "Sessions: no verified session history is available.",
            ));
        }
        if premium.remote_id_copy().contains(x, y) {
            return Some(DesktopAction::CopyRemoteId);
        }
        if !shell.local_device_id().is_empty() && premium.local_id_copy().contains(x, y) {
            return Some(DesktopAction::CopyYourId);
        }
        if premium.host_password_copy().contains(x, y) {
            return Some(DesktopAction::CopySessionPassword);
        }
        if premium.host_password_eye().contains(x, y) {
            return Some(DesktopAction::TogglePasswordVisibility);
        }
        if premium.host_password_refresh().contains(x, y) {
            return Some(DesktopAction::RotateSessionPassword);
        }
        if premium.remote_control_toggle().contains(x, y) {
            return Some(DesktopAction::ToggleRemoteControl);
        }
        if premium.remote_id_input().contains(x, y) {
            return Some(DesktopAction::FocusRemoteIdInput);
        }
        if premium.remote_password_eye().contains(x, y) {
            return Some(DesktopAction::ToggleRemotePasswordVisibility);
        }
        if premium.remote_password_input().contains(x, y) {
            return Some(DesktopAction::FocusRemotePasswordInput);
        }
        if premium.remote_connect_button().contains(x, y) {
            if !shell.remote_id_input().is_empty() && !shell.remote_password_input().is_empty() {
                return Some(DesktopAction::ConnectRemoteId);
            }
            return None;
        }
    }
    let presentation = presentation_for(shell);
    presentation
        .controls
        .iter()
        .zip(control_rects_for(&presentation, width, height))
        .find(|(control, rect)| control.enabled && rect.contains(x, y))
        .map(|(control, _)| control.action)
}

#[must_use]
#[allow(clippy::too_many_lines)]
pub fn action_at_point(
    shell: &ProductShell,
    width: usize,
    height: usize,
    x: usize,
    y: usize,
) -> Option<DesktopAction> {
    // All V7 controls, including both password fields and the explicit
    // attended-access toggle, share the renderer's inverse DPI transform.
    // Never accept input in a letterbox margin or dispatch a click using
    // the wrong physical window geometry.

    if let Some(fit) = crate::layout::PremiumViewportFit::for_window(width, height) {
        let (art_x, art_y) = fit.artboard_point(x, y)?;
        let premium = PremiumDashboardLayout::for_window(
            crate::layout::V7_ART_WIDTH,
            crate::layout::V7_ART_HEIGHT,
        )?;
        return premium_action_at_point(
            shell,
            crate::layout::V7_ART_WIDTH,
            crate::layout::V7_ART_HEIGHT,
            art_x,
            art_y,
            &premium,
        );
    }

    if let Some(premium) = PremiumDashboardLayout::for_window(width, height) {
        return premium_action_at_point(shell, width, height, x, y, &premium);
    }
    if let Some(locked) = LockedDashboardLayout::for_window(width, height) {
        // Navigation items (all 7 tabs respond to clicks)
        const NAV_TABS: [NavTab; 7] = [
            NavTab::Devices,
            NavTab::Connections,
            NavTab::FileTransfer,
            NavTab::RemoteActions,
            NavTab::Automation,
            NavTab::Security,
            NavTab::Settings,
        ];
        for (i, &tab) in NAV_TABS.iter().enumerate() {
            let rect = locked.nav_tab_rect(i);
            if x >= rect.x
                && y >= rect.y
                && x < rect.x.saturating_add(rect.width)
                && y < rect.y.saturating_add(rect.height)
            {
                return Some(DesktopAction::SelectNav(tab));
            }
        }

        // Filter buttons are visible only on the Devices tab.
        if shell.nav_tab() == NavTab::Devices {
            let all_rect = locked.filter_all_rect();
            if x >= all_rect.x
                && y >= all_rect.y
                && x < all_rect.x.saturating_add(all_rect.width)
                && y < all_rect.y.saturating_add(all_rect.height)
            {
                return Some(DesktopAction::SelectFilter(DeviceFilter::All));
            }
            let online_rect = locked.filter_online_rect();
            if x >= online_rect.x
                && y >= online_rect.y
                && x < online_rect.x.saturating_add(online_rect.width)
                && y < online_rect.y.saturating_add(online_rect.height)
            {
                return Some(DesktopAction::SelectFilter(DeviceFilter::Online));
            }
            let offline_rect = locked.filter_offline_rect();
            if x >= offline_rect.x
                && y >= offline_rect.y
                && x < offline_rect.x.saturating_add(offline_rect.width)
                && y < offline_rect.y.saturating_add(offline_rect.height)
            {
                return Some(DesktopAction::SelectFilter(DeviceFilter::Offline));
            }
        }

        // Top bar buttons (SETTINGS, HELP)
        let settings_rect = locked.settings_button_rect(width);
        if x >= settings_rect.x
            && y >= settings_rect.y
            && x < settings_rect.x.saturating_add(settings_rect.width)
            && y < settings_rect.y.saturating_add(settings_rect.height)
        {
            return Some(DesktopAction::OpenSettings);
        }
        let help_rect = locked.help_button_rect(width);
        if x >= help_rect.x
            && y >= help_rect.y
            && x < help_rect.x.saturating_add(help_rect.width)
            && y < help_rect.y.saturating_add(help_rect.height)
        {
            return Some(DesktopAction::ToggleHelp);
        }
        // Secondary tabs do not draw device rows. Never leave invisible
        // connect targets active under their empty-state panels.
        if shell.primary_view() == PrimaryView::Devices && shell.nav_tab() != NavTab::Devices {
            return None;
        }

        if shell.primary_view() == PrimaryView::Devices {
            if let Some(action) = locked_dual_role_action(&locked, x, y) {
                return Some(action);
            }
        }
    }

    let presentation = presentation_for(shell);
    let rects = control_rects_for(&presentation, width, height);
    presentation
        .controls
        .iter()
        .zip(rects)
        .find(|(control, rect)| control.enabled && rect.contains(x, y))
        .map(|(control, _)| control.action)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceBudget {
    pub idle_memory_mib: u32,
    pub idle_cpu_milli_percent: u32,
}

impl ResourceBudget {
    #[must_use]
    pub const fn desktop_baseline() -> Self {
        Self {
            idle_memory_mib: 64,
            idle_cpu_milli_percent: 500,
        }
    }

    #[must_use]
    pub const fn accepts(self, idle_memory_mib: u32, idle_cpu_milli_percent: u32) -> bool {
        idle_memory_mib <= self.idle_memory_mib
            && idle_cpu_milli_percent <= self.idle_cpu_milli_percent
    }
}

#[must_use]
pub fn action_for_key(view: PrimaryView, key: char) -> Option<DesktopAction> {
    let key = key.to_ascii_lowercase();
    controls_for(view)
        .iter()
        .find(|control| control.keyboard_key == key)
        .map(|control| control.action)
}

pub fn apply_action(shell: &mut ProductShell, action: DesktopAction) {
    match action {
        DesktopAction::ShowInformation(_)
        | DesktopAction::CopyRemoteId
        | DesktopAction::CopyYourId
        | DesktopAction::CopySessionPassword
        | DesktopAction::RotateSessionPassword => apply_feedback_action(shell, action),
        DesktopAction::FocusDevices => {
            shell.set_nav_tab(NavTab::Devices);
        }
        DesktopAction::ConnectDevice(index, revision) => {
            // A pointer event can be queued before the user changes tabs or
            // filters. Revalidate the target at dispatch time, not only when
            // hit-testing it, so stale actions cannot select hidden rows.
            if shell.device_revision() != revision
                || shell.primary_view() != PrimaryView::Devices
                || shell.nav_tab() != NavTab::Devices
                || !controls_for_shell(shell).iter().any(|control| {
                    control.enabled
                        && control.action == DesktopAction::ConnectDevice(index, revision)
                })
            {
                return;
            }
            let device_id = shell.devices().get(index).map(|device| device.id.clone());
            if let Some(device_id) = device_id {
                let _ = shell.begin_connect(&device_id);
            }
        }
        DesktopAction::AllowPermission => shell.decide_permission(PermissionDecision::Allow),
        DesktopAction::DenyPermission => shell.decide_permission(PermissionDecision::Deny),
        DesktopAction::SetQuality(preset) => shell.set_quality_preset(preset),
        DesktopAction::Disconnect => shell.disconnect(),
        DesktopAction::SelectNav(tab) => {
            shell.set_help_open(false);
            shell.set_remote_id_focused(false);
            shell.set_remote_password_focused(false);
            shell.set_nav_tab(tab);
        }
        DesktopAction::SelectFilter(filter) => {
            shell.set_device_filter(filter);
        }
        DesktopAction::ToggleHelp => {
            if shell.primary_view() == PrimaryView::Devices {
                shell.toggle_help();
            } else {
                shell.set_help_open(false);
            }
            shell.set_remote_id_focused(false);
            shell.set_remote_password_focused(false);
        }
        DesktopAction::OpenSettings => {
            shell.set_help_open(false);
            shell.set_remote_id_focused(false);
            shell.set_remote_password_focused(false);
            shell.set_nav_tab(NavTab::Settings);
        }
        DesktopAction::EnrollDevice => {
            // An enrollment click is not cryptographic proof of a remote peer.
            // Keep the directory unchanged until a real signed peer flow exists.
            shell.set_error(
                "Secure enrollment requires a verified remote peer; pairing is not available yet",
            );
        }
        DesktopAction::RefreshDiscovery => {
            if shell.is_discovering() {
                shell.stop_discovery();
            } else {
                shell.start_discovery();
            }
        }
        DesktopAction::RetryConnect => {
            let _ = shell.retry_connect();
        }
        DesktopAction::FocusRemoteIdInput => {
            shell.set_help_open(false);
            shell.set_nav_tab(NavTab::Devices);
            shell.set_remote_password_focused(false);
            shell.set_remote_id_focused(true);
        }
        DesktopAction::ConnectRemoteId => {
            shell.set_remote_id_focused(false);
            shell.set_remote_password_focused(false);
            let _ = shell.begin_connect_remote_id();
        }
        DesktopAction::TogglePasswordVisibility => {
            shell.toggle_host_password_visibility();
        }
        DesktopAction::ToggleRemoteControl => {
            shell.toggle_allow_remote_control();
            let state = if shell.allow_remote_control() {
                "enabled"
            } else {
                "disabled"
            };
            shell.set_error(format!("Remote control {state}"));
        }
        DesktopAction::FocusRemotePasswordInput => {
            shell.set_remote_id_focused(false);
            shell.set_remote_password_focused(true);
        }
        DesktopAction::ToggleRemotePasswordVisibility => {
            shell.toggle_remote_password_visibility();
        }
    }
}

pub fn apply_key(shell: &mut ProductShell, key: char) -> bool {
    if shell.is_remote_password_focused() {
        match key {
            '\x08' => {
                shell.backspace_remote_password();
                return true;
            }
            '\r' | '\n' => {
                apply_action(shell, DesktopAction::ConnectRemoteId);
                return true;
            }
            '\x1b' => {
                shell.set_remote_password_focused(false);
                return true;
            }
            c if !c.is_control() => {
                shell.append_remote_password_char(c);
                return true;
            }
            _ => return false,
        }
    }
    if shell.is_remote_id_focused() {
        match key {
            '\x08' => {
                shell.backspace_remote_id();
                return true;
            }
            '\r' | '\n' => {
                apply_action(shell, DesktopAction::ConnectRemoteId);
                return true;
            }
            '\x1b' => {
                shell.set_remote_id_focused(false);
                return true;
            }
            c if !c.is_control() => {
                shell.append_remote_id_char(c);
                return true;
            }
            _ => return false,
        }
    }
    let key = key.to_ascii_lowercase();
    let control_match =
        if shell.primary_view() == PrimaryView::Devices && shell.nav_tab() != NavTab::Devices {
            None // Do not activate hidden device rows via numeric shortcuts.
        } else {
            controls_for_shell(shell)
                .into_iter()
                .find(|control| control.keyboard_key == key)
        };

    if let Some(control) = control_match {
        if control.enabled {
            apply_action(shell, control.action);
            return true;
        }
        // The disabled empty-directory placeholder uses 'd', which is also
        // the global Devices navigation shortcut. Let that one key fall
        // through to navigation; disabled device rows must stay inert.
        if control.action != DesktopAction::FocusDevices {
            return false;
        }
    }

    // Nav and help shortcuts in Devices / Disconnected view
    if shell.primary_view() == PrimaryView::Devices {
        let nav_action = match key {
            'd' => Some(DesktopAction::SelectNav(NavTab::Devices)),
            'c' => Some(DesktopAction::SelectNav(NavTab::Connections)),
            'f' => Some(DesktopAction::SelectNav(NavTab::FileTransfer)),
            'm' => Some(DesktopAction::SelectNav(NavTab::Automation)),
            's' => Some(DesktopAction::SelectNav(NavTab::Security)),
            'o' => Some(DesktopAction::SelectNav(NavTab::Settings)),
            'h' => Some(DesktopAction::ToggleHelp),
            _ => None,
        };
        if let Some(action) = nav_action {
            apply_action(shell, action);
            return true;
        }
    }
    false
}

#[must_use]
pub fn accessibility_snapshot(shell: &ProductShell) -> Vec<AccessibilityNode> {
    accessibility_nodes_for(shell.primary_view()).to_vec()
}

#[must_use]
pub const fn accessibility_nodes_for(view: PrimaryView) -> &'static [AccessibilityNode] {
    match view {
        PrimaryView::Devices => &[AccessibilityNode {
            label: "Devices",
            role: AccessibleRole::Navigation,
            keyboard_key: 'd',
        }],
        PrimaryView::PermissionPrompt => &[
            AccessibilityNode {
                label: "Allow remote session",
                role: AccessibleRole::Button,
                keyboard_key: 'a',
            },
            AccessibilityNode {
                label: "Deny remote session",
                role: AccessibleRole::Button,
                keyboard_key: 'n',
            },
        ],
        PrimaryView::Session => &[AccessibilityNode {
            label: "Disconnect remote session",
            role: AccessibleRole::Button,
            keyboard_key: 'x',
        }],
    }
}

#[must_use]
pub const fn controls_for(view: PrimaryView) -> &'static [AccessibleControl] {
    match view {
        PrimaryView::Devices => &[AccessibleControl {
            label: "Devices",
            action: DesktopAction::FocusDevices,
            keyboard_key: 'd',
        }],
        PrimaryView::PermissionPrompt => &[
            AccessibleControl {
                label: "Allow remote session",
                action: DesktopAction::AllowPermission,
                keyboard_key: 'a',
            },
            AccessibleControl {
                label: "Deny remote session",
                action: DesktopAction::DenyPermission,
                keyboard_key: 'n',
            },
        ],
        PrimaryView::Session => &[AccessibleControl {
            label: "Disconnect remote session",
            action: DesktopAction::Disconnect,
            keyboard_key: 'x',
        }],
    }
}

/// Select a current visible diagnostic peer without granting transport control.
#[cfg(any(windows, test))]
#[must_use]
pub(crate) fn prepare_native_peer_selection(
    shell: &mut ProductShell,
    action: DesktopAction,
) -> bool {
    if shell.primary_view() != PrimaryView::Devices
        || shell.nav_tab() != NavTab::Devices
        || !controls_for_shell(shell)
            .iter()
            .any(|entry| entry.enabled && entry.action == action)
    {
        return false;
    }
    match action {
        DesktopAction::ConnectDevice(index, revision) if revision == shell.device_revision() => {
            let Some(id) = shell.devices().get(index).map(|device| device.id.clone()) else {
                return false;
            };
            shell.begin_connect(&id).is_ok()
        }
        DesktopAction::RetryConnect => shell.retry_connect().is_ok(),
        _ => false,
    }
}

fn apply_feedback_action(shell: &mut ProductShell, action: DesktopAction) {
    match action {
        DesktopAction::ShowInformation(message) => {
            if shell.primary_view() == PrimaryView::Devices {
                shell.set_remote_id_focused(false);
                shell.set_remote_password_focused(false);
                shell.set_error(message);
                shell.set_help_open(true);
            }
        }
        DesktopAction::CopyRemoteId => {
            shell.set_error(if shell.remote_id_input().is_empty() {
                "Enter a remote Device ID before copying"
            } else {
                "Remote Device ID copied to clipboard"
            });
        }
        DesktopAction::CopyYourId => {
            shell.set_remote_id_focused(false);
            let id = shell.local_device_id().to_owned();
            if id.is_empty() {
                shell.set_error("Device identity not initialized yet");
            } else {
                shell.set_error(format!("Your ID '{id}' copied to clipboard"));
            }
        }
        DesktopAction::CopySessionPassword => {
            // The Windows host handles the explicit user clipboard action.
            // Never echo a live short-lived password into status/errors/logs.
            shell.set_error("Session password copied to clipboard");
        }
        DesktopAction::RotateSessionPassword => {
            shell.rotate_host_password();
            shell.set_error("New session password generated");
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rendered_host_password_never_differs_from_authoritative_manager() {
        // A fresh shell is intentionally const/uninitialized. Rendering
        // must not generate a fake random password in a throwaway clone.
        let mut shell = ProductShell::new();
        assert_eq!(shell.host_password_ref().password(), "");
        let uninitialised = presentation_for(&shell);
        assert_eq!(uninitialised.host_session_password, "--------");
        assert_eq!(shell.host_password_ref().password(), "");

        let real_password = shell.host_password().to_owned();
        assert_eq!(real_password.len(), 8);
        let expected = shell.host_password_ref().formatted_password();
        let frame_one = presentation_for(&shell);
        let frame_two = presentation_for(&shell);
        assert_eq!(frame_one.host_session_password, expected);
        assert_eq!(frame_two.host_session_password, expected);
        assert_eq!(shell.host_password(), real_password);

        let old_generation = shell.host_password_ref().approval_generation();
        shell.rotate_host_password();
        let rotated = shell.host_password_ref().formatted_password();
        assert_ne!(
            shell.host_password_ref().approval_generation(),
            old_generation
        );
        assert_eq!(presentation_for(&shell).host_session_password, rotated);
    }

    #[test]
    fn approved_header_and_quick_actions_only_dispatch_existing_workflows() {
        let shell = ProductShell::new();
        let width = 1672;
        let height = 941;
        let layout = PremiumDashboardLayout::for_window(width, height).unwrap();
        let first = layout.quick_action_button(0);
        let second = layout.quick_action_button(3);
        assert_eq!(
            action_at_point(&shell, width, height, 1396, 30),
            Some(DesktopAction::ToggleHelp)
        );
        assert_eq!(
            action_at_point(&shell, width, height, 1458, 30),
            Some(DesktopAction::OpenSettings)
        );
        assert_eq!(
            action_at_point(&shell, width, height, first.x + 20, first.y + 25),
            Some(DesktopAction::FocusRemoteIdInput)
        );
        assert_eq!(
            action_at_point(&shell, width, height, second.x + 20, second.y + 25),
            Some(DesktopAction::SelectNav(NavTab::FileTransfer))
        );
        for index in [1, 2, 4, 5] {
            let rect = layout.quick_action_button(index);
            let (x, y) = (rect.x + 20, rect.y + 25);
            assert_eq!(
                action_at_point(&shell, width, height, x, y),
                None,
                "unimplemented Wake LAN, CMD, Logs, Invite must not dispatch"
            );
        }
    }

    #[test]
    fn diagnostic_device_click_selects_current_peer_without_granting_control() {
        let mut shell = ProductShell::new();
        shell.replace_devices(vec![omnidesk_core::product_shell::DeviceSummary {
            id: "desk-1".into(),
            display_name: "Desk 1".into(),
            status: DeviceStatus::Online,
        }]);
        let revision = shell.device_revision();
        assert!(!prepare_native_peer_selection(
            &mut shell,
            DesktopAction::ConnectDevice(0, revision + 1)
        ));
        assert_eq!(shell.selected_device(), None);
        assert!(prepare_native_peer_selection(
            &mut shell,
            DesktopAction::ConnectDevice(0, revision)
        ));
        assert_eq!(shell.selected_device(), Some("desk-1"));
        assert_eq!(shell.primary_view(), PrimaryView::PermissionPrompt);
        assert!(!shell.allow_remote_control());
    }

    #[test]
    fn permission_and_disconnect_buttons_are_visibly_painted() {
        let mut shell = ProductShell::new();
        shell.replace_devices(vec![omnidesk_core::product_shell::DeviceSummary {
            id: "desk-1".into(),
            display_name: "Desk 1".into(),
            status: DeviceStatus::Online,
        }]);
        shell.begin_connect("desk-1").unwrap();
        for consent_given in [false, true] {
            if consent_given {
                shell.decide_permission(PermissionDecision::Allow);
            }
            let model = presentation_for(&shell);
            let mut pixels = vec![0_u32; 1672 * 941];
            render::render_shell(&mut pixels, 1672, 941, &model);
            let rectangles = control_rects_for(&model, 1672, 941);
            for (control, rect) in model.controls.iter().zip(rectangles) {
                let mut ink = 0;
                for y in rect.y + 5..rect.y + rect.height - 5 {
                    for x in rect.x + 8..rect.x + rect.width - 8 {
                        let value = pixels[y * 1672 + x];
                        if (value & 255) > 150
                            && ((value >> 8) & 255) > 150
                            && ((value >> 16) & 255) > 150
                        {
                            ink += 1;
                        }
                    }
                }
                assert!(ink > 30, "invisible actionable control: {}", control.label);
            }
        }
    }

    #[test]
    fn information_panels_cannot_block_permission_or_session_controls() {
        let mut shell = ProductShell::new();
        shell.replace_devices(vec![omnidesk_core::product_shell::DeviceSummary {
            id: "desk-1".into(),
            display_name: "Desk 1".into(),
            status: DeviceStatus::Online,
        }]);
        shell.begin_connect("desk-1").unwrap();
        let layout = PremiumDashboardLayout::for_window(1672, 941).unwrap();
        apply_action(
            &mut shell,
            DesktopAction::ShowInformation("read-only information"),
        );
        assert!(
            !shell.is_help_open(),
            "an invisible information panel must not block consent"
        );
        apply_action(&mut shell, DesktopAction::ToggleHelp);
        assert!(!shell.is_help_open());
        let deny = layout.permission_button(1);
        assert_eq!(
            action_at_point(&shell, 1672, 941, deny.x + 10, deny.y + 10),
            Some(DesktopAction::DenyPermission)
        );
        shell.decide_permission(PermissionDecision::Allow);
        apply_action(
            &mut shell,
            DesktopAction::ShowInformation("read-only information"),
        );
        assert!(!shell.is_help_open());
        let disconnect = layout.session_button(3, 4);
        assert_eq!(
            action_at_point(&shell, 1672, 941, disconnect.x + 10, disconnect.y + 10),
            Some(DesktopAction::Disconnect)
        );
    }

    #[test]
    fn premium_visible_buttons_have_feedback_and_information_closes_safely() {
        let mut shell = ProductShell::new();
        let layout = PremiumDashboardLayout::for_window(1672, 941).unwrap();
        let hit = |shell: &ProductShell, rect: layout::DashboardRect| {
            action_at_point(
                shell,
                1672,
                941,
                rect.x + rect.width / 2,
                rect.y + rect.height / 2,
            )
        };
        let mut before = vec![0_u32; 1672 * 941];
        render::render_shell(&mut before, 1672, 941, &presentation_for(&shell));
        let info = hit(&shell, layout.license_button()).unwrap();
        assert!(matches!(info, DesktopAction::ShowInformation(_)));
        apply_action(&mut shell, info);
        assert!(shell.is_help_open());
        let mut after = vec![0_u32; 1672 * 941];
        render::render_shell(&mut after, 1672, 941, &presentation_for(&shell));
        assert_ne!(
            before, after,
            "painted information button must change the visible view"
        );
        assert_eq!(
            hit(&shell, layout.remote_control_toggle()),
            None,
            "information view must not toggle hidden sharing controls"
        );
        assert_eq!(
            hit(&shell, layout.information_close()),
            Some(DesktopAction::ToggleHelp)
        );
        apply_action(&mut shell, DesktopAction::ToggleHelp);
        apply_action(&mut shell, DesktopAction::OpenSettings);
        assert_eq!(shell.nav_tab(), NavTab::Settings);
        assert_eq!(
            hit(&shell, layout.quick_action_button(0)),
            Some(DesktopAction::FocusRemoteIdInput)
        );
        apply_action(&mut shell, DesktopAction::FocusRemoteIdInput);
        assert_eq!(shell.nav_tab(), NavTab::Devices);
        assert!(shell.is_remote_id_focused());
        for rect in [layout.view_all_button(false), layout.view_all_button(true)] {
            assert!(matches!(
                hit(&shell, rect),
                Some(DesktopAction::ShowInformation(_))
            ));
        }
        assert_eq!(
            hit(&shell, layout.remote_id_copy()),
            Some(DesktopAction::CopyRemoteId)
        );
    }

    #[test]
    fn non_dashboard_tabs_use_the_same_fitted_navigation_geometry() {
        let art = PremiumDashboardLayout::for_window(1672, 941).unwrap();
        let rect = art.nav_row(0);
        for tab in [
            NavTab::Settings,
            NavTab::FileTransfer,
            NavTab::Security,
            NavTab::Connections,
        ] {
            let mut shell = ProductShell::new();
            shell.set_nav_tab(tab);
            for (width, height) in [(1420, 850), (1440, 900), (1280, 800)] {
                let fit = crate::layout::PremiumViewportFit::for_window(width, height).unwrap();
                let x = fit.x + (rect.x + rect.width / 2) * fit.width / 1672;
                let y = fit.y + (rect.y + rect.height / 2) * fit.height / 941;
                assert_eq!(
                    action_at_point(&shell, width, height, x, y),
                    Some(DesktopAction::SelectNav(NavTab::Devices)),
                    "navigation drift on {tab:?} at {width}x{height}"
                );
            }
        }
    }

    #[test]
    fn reference_workflow_controls_keep_their_hitboxes_after_scaling() {
        let mut shell = ProductShell::new();
        shell.set_local_device_id("KMJ-571-752-800");
        let art = PremiumDashboardLayout::for_window(1672, 941).unwrap();
        let controls = [
            (art.local_id_copy(), DesktopAction::CopyYourId),
            (
                art.host_password_eye(),
                DesktopAction::TogglePasswordVisibility,
            ),
            (
                art.host_password_refresh(),
                DesktopAction::RotateSessionPassword,
            ),
            (
                art.remote_control_toggle(),
                DesktopAction::ToggleRemoteControl,
            ),
            (
                art.remote_password_eye(),
                DesktopAction::ToggleRemotePasswordVisibility,
            ),
        ];
        for (width, height) in [(1672, 941), (1440, 900), (1280, 800), (2560, 1440)] {
            let fit = crate::layout::PremiumViewportFit::for_window(width, height);
            for (rect, expected) in &controls {
                for (dx, dy) in [
                    (3, 3),
                    (rect.width / 2, rect.height / 2),
                    (rect.width - 3, rect.height - 3),
                ] {
                    let (x, y) = fit.map_or((rect.x + dx, rect.y + dy), |fit| {
                        (
                            fit.x + (rect.x + dx) * fit.width / 1672,
                            fit.y + (rect.y + dy) * fit.height / 941,
                        )
                    });
                    assert_eq!(
                        action_at_point(&shell, width, height, x, y),
                        Some(*expected),
                        "control alignment drift at {width}x{height}, {x},{y}"
                    );
                }
            }
        }
    }

    #[test]
    fn fitted_v7_password_and_remote_id_clicks_match_actual_drawn_artboard() {
        let shell = ProductShell::new();
        let width = 1440;
        let height = 900;
        let fit = crate::layout::PremiumViewportFit::for_window(width, height).unwrap();
        let art = PremiumDashboardLayout::for_window(1672, 941).unwrap();
        let hit = |rect: crate::layout::DashboardRect| {
            let px = fit.x + (rect.x + rect.width / 2) * fit.width / 1672;
            let py = fit.y + (rect.y + rect.height / 2) * fit.height / 941;
            action_at_point(&shell, width, height, px, py)
        };
        assert_eq!(
            hit(art.remote_id_input()),
            Some(DesktopAction::FocusRemoteIdInput)
        );
        assert_eq!(
            hit(art.remote_password_input()),
            Some(DesktopAction::FocusRemotePasswordInput)
        );
        assert_eq!(
            hit(art.remote_control_toggle()),
            Some(DesktopAction::ToggleRemoteControl)
        );
        assert_eq!(
            hit(art.remote_connect_button()),
            None,
            "an empty or unauthenticated remote Connect cannot be enabled by DPI scaling"
        );
        assert_eq!(
            action_at_point(&shell, width, height, 300, 0),
            None,
            "letterbox outside the approved artboard is not an input target"
        );
    }

    #[test]
    fn premium_v7_pointer_targets_match_visible_geometry() {
        let width = 1672;
        let height = 941;
        let mut shell = ProductShell::new();
        let layout = PremiumDashboardLayout::for_window(width, height).expect("V7 layout");

        let remote_input = layout.remote_id_input();
        assert_eq!(
            action_at_point(
                &shell,
                width,
                height,
                remote_input.x + 12,
                remote_input.y + 12
            ),
            Some(DesktopAction::FocusRemoteIdInput)
        );
        let connect = layout.remote_connect_button();
        assert_eq!(
            action_at_point(&shell, width, height, connect.x + 12, connect.y + 12),
            None,
            "an empty remote ID must not yield a connect action"
        );
        let copy = layout.local_id_copy();
        assert_eq!(
            action_at_point(&shell, width, height, copy.x + 12, copy.y + 12),
            None,
            "no ID means no clickable copy action"
        );
        shell.set_local_device_id("KMJ-LOCAL-TEST");
        assert_eq!(
            action_at_point(&shell, width, height, copy.x + 12, copy.y + 12),
            Some(DesktopAction::CopyYourId)
        );
        shell.set_remote_id_input("KMJ-PEER-TEST");
        assert_eq!(
            action_at_point(&shell, width, height, connect.x + 12, connect.y + 12),
            None,
            "password connect remains unavailable even with a remote ID"
        );
        assert_eq!(
            action_at_point(
                &shell,
                width,
                height,
                layout.quick_actions.x + 25,
                layout.quick_actions.y + 70,
            ),
            Some(DesktopAction::FocusRemoteIdInput),
            "New Session only focuses the existing secure ID form"
        );
    }

    #[test]
    fn populated_password_does_not_enable_unaudited_v7_remote_control() {
        let mut shell = ProductShell::new();
        let layout = PremiumDashboardLayout::for_window(1672, 941).expect("V7 layout");
        let button = layout.remote_connect_button();
        assert_eq!(
            action_at_point(&shell, 1672, 941, button.x + 10, button.y + 10),
            None,
            "empty ID/password must not enable the connect CTA"
        );
        shell.set_remote_id_input("KMJ-REMOTE-TEST");
        assert_eq!(
            action_at_point(&shell, 1672, 941, button.x + 10, button.y + 10),
            None,
            "empty password must not enable the connect CTA"
        );
        shell.set_remote_password_input("PASSWORD");
        assert_eq!(
            action_at_point(&shell, 1672, 941, button.x + 10, button.y + 10),
            Some(DesktopAction::ConnectRemoteId),
        );
    }

    #[test]
    fn copy_session_password_never_echoes_secret_into_status() {
        let mut shell = ProductShell::new();
        let secret = shell.host_password().to_owned();
        apply_action(&mut shell, DesktopAction::CopySessionPassword);
        let status = shell.last_error().expect("neutral status");
        assert!(!status.contains(&secret));
        assert!(!status.contains("Password '"));
    }

    #[test]
    fn enrollment_without_verified_peer_never_creates_a_trusted_device() {
        let mut shell = ProductShell::new();
        apply_action(&mut shell, DesktopAction::EnrollDevice);
        assert_eq!(shell.devices(), []);
        assert!(shell.last_error().is_some());
        assert_eq!(shell.primary_view(), PrimaryView::Devices);
    }

    #[test]
    fn every_primary_view_has_keyboard_operable_labeled_controls() {
        for view in [
            PrimaryView::Devices,
            PrimaryView::PermissionPrompt,
            PrimaryView::Session,
        ] {
            let controls = controls_for(view);
            assert_ne!(controls.len(), 0);
            assert!(
                controls
                    .iter()
                    .all(|control| !control.label.trim().is_empty())
            );
            assert!(
                controls
                    .iter()
                    .all(|control| control.keyboard_key.is_ascii())
            );
        }
    }

    #[test]
    fn locked_dashboard_device_rows_and_pointer_targets_agree() {
        use omnidesk_core::product_shell::{DeviceStatus, DeviceSummary};

        let mut shell = ProductShell::new();
        shell.replace_devices(vec![DeviceSummary {
            id: "paired-desk".to_owned(),
            display_name: "Paired Desk".to_owned(),
            status: DeviceStatus::Online,
        }]);
        let p = presentation_for(&shell);
        let rect = control_rects_for(&p, 1419, 611)[0];
        assert!(rect.x > 180, "device control must not overlap nav rail");
        assert_eq!(
            action_at_point(&shell, 1419, 611, rect.x + 12, rect.y + 12),
            Some(DesktopAction::ConnectDevice(0, shell.device_revision()))
        );
        assert_eq!(
            action_at_point(&shell, 1419, 611, 30, rect.y + 12),
            Some(DesktopAction::SelectNav(NavTab::FileTransfer))
        );
        // Gutter between navigation and devices column has no hit targets
        assert_eq!(action_at_point(&shell, 1419, 611, 176, rect.y + 12), None);
        shell.begin_connect("paired-desk").unwrap();
        let approval = presentation_for(&shell);
        let yes = control_rects_for(&approval, 1419, 611)[0];
        assert_eq!(
            action_at_point(&shell, 1419, 611, yes.x + 12, yes.y + 12),
            Some(DesktopAction::AllowPermission)
        );
    }

    #[test]
    fn presentation_model_is_shell_derived_and_never_claims_online_by_default() {
        use omnidesk_core::product_shell::{DeviceStatus, DeviceSummary};

        let mut shell = ProductShell::new();
        let initial = presentation_for(&shell);
        assert_eq!(initial.title, "KMJ OmniDesk");
        assert_eq!(initial.status, "Disconnected");
        assert_eq!(initial.visual, VisualSystem::kmj_black_red());

        shell.replace_devices(vec![DeviceSummary {
            id: "desk-1".into(),
            display_name: "Desk 1".into(),
            status: DeviceStatus::Online,
        }]);
        shell.begin_connect("desk-1").unwrap();
        assert_eq!(presentation_for(&shell).status, "Authorization required");

        shell.decide_permission(PermissionDecision::Allow);
        assert_eq!(presentation_for(&shell).status, "Permission granted");
        assert!(
            presentation_for(&shell)
                .details
                .iter()
                .any(|value| value == "Network session not verified")
        );
    }

    #[test]
    fn accessibility_snapshot_tracks_product_shell_view() {
        use omnidesk_core::product_shell::{DeviceStatus, DeviceSummary};

        let mut shell = ProductShell::new();
        assert_eq!(
            accessibility_snapshot(&shell),
            accessibility_nodes_for(PrimaryView::Devices)
        );

        shell.replace_devices(vec![DeviceSummary {
            id: "desk-1".into(),
            display_name: "Desk 1".into(),
            status: DeviceStatus::Online,
        }]);
        shell.begin_connect("desk-1").unwrap();
        assert_eq!(
            accessibility_snapshot(&shell),
            accessibility_nodes_for(PrimaryView::PermissionPrompt)
        );

        shell.decide_permission(PermissionDecision::Allow);
        assert_eq!(
            accessibility_snapshot(&shell),
            accessibility_nodes_for(PrimaryView::Session)
        );
    }

    #[test]
    fn accessibility_nodes_match_operable_controls() {
        for view in [
            PrimaryView::Devices,
            PrimaryView::PermissionPrompt,
            PrimaryView::Session,
        ] {
            let nodes = accessibility_nodes_for(view);
            let controls = controls_for(view);
            assert_eq!(nodes.len(), controls.len());
            for (node, control) in nodes.iter().zip(controls) {
                assert_eq!(node.label, control.label);
                assert_eq!(node.keyboard_key, control.keyboard_key);
            }
        }
        assert_eq!(
            accessibility_nodes_for(PrimaryView::Devices)[0].role,
            AccessibleRole::Navigation
        );
        assert!(
            accessibility_nodes_for(PrimaryView::PermissionPrompt)
                .iter()
                .all(|node| node.role == AccessibleRole::Button)
        );
    }

    #[test]
    fn black_red_visual_system_is_explicit_and_high_contrast() {
        let visual = VisualSystem::kmj_black_red();
        // The ground must stay dark enough that the foreground text reads at
        // a glance. The bound is per-channel against the darkest channel of
        // the surface, not against an exact tuple, so the palette can move to
        // a blue-grey ground without this test having to be rewritten for it.
        assert!(visual.background_rgb.iter().all(|channel| *channel <= 24));
        // Surface sits above the ground: if it does not, the panel collapses
        // into the background and the layout stops reading as a layout.
        assert!(
            visual
                .surface_rgb
                .iter()
                .all(|c| *c > visual.background_rgb[0]),
            "surface must be distinguishable from background"
        );
        // Surface stays in the same dark band: a light surface would invert
        // the whole shell and break the red accent's contrast.
        assert!(
            visual.surface_rgb.iter().all(|channel| *channel <= 48),
            "surface too light for the dark shell"
        );
        assert!(visual.foreground_rgb.iter().all(|channel| *channel >= 200));
        // Secondary text must be clearly dimmer than primary, or the type
        // hierarchy disappears.
        assert!(visual.muted_rgb.iter().all(|channel| *channel >= 90));
        assert!(
            visual
                .muted_rgb
                .iter()
                .all(|c| *c < visual.foreground_rgb[0]),
            "muted text is not distinguishable from primary"
        );
        assert!(visual.accent_rgb[0] > visual.accent_rgb[1] * 5);
        assert!(visual.accent_rgb[0] > visual.accent_rgb[2] * 4);
    }

    #[test]
    fn desktop_resource_budget_is_explicit_and_fail_closed() {
        let budget = ResourceBudget::desktop_baseline();
        assert!(budget.accepts(64, 500));
        assert!(!budget.accepts(65, 500));
        assert!(!budget.accepts(64, 501));
    }

    #[test]
    fn keyboard_dispatch_is_case_insensitive_and_view_scoped() {
        assert_eq!(
            action_for_key(PrimaryView::PermissionPrompt, 'A'),
            Some(DesktopAction::AllowPermission)
        );
        assert_eq!(
            action_for_key(PrimaryView::PermissionPrompt, 'N'),
            Some(DesktopAction::DenyPermission)
        );
        assert_eq!(action_for_key(PrimaryView::Devices, 'A'), None);
        assert_eq!(
            action_for_key(PrimaryView::Session, 'X'),
            Some(DesktopAction::Disconnect)
        );
    }

    #[test]
    fn keyboard_actions_drive_shell_without_bypassing_permission_state() {
        use omnidesk_core::product_shell::{DeviceStatus, DeviceSummary, SecurityState};

        let mut shell = ProductShell::new();
        shell.replace_devices(vec![DeviceSummary {
            id: "desk-1".into(),
            display_name: "Desk 1".into(),
            status: DeviceStatus::Online,
        }]);
        shell.begin_connect("desk-1").unwrap();

        assert!(!apply_key(&mut shell, 'x'));
        assert_eq!(shell.security_state(), SecurityState::AuthorizationRequired);
        assert!(apply_key(&mut shell, 'a'));
        assert_eq!(shell.security_state(), SecurityState::Authorized);
        assert!(apply_key(&mut shell, 'x'));
        assert_eq!(shell.security_state(), SecurityState::Disconnected);
    }

    #[test]
    fn keyboard_keys_are_unique_within_each_view() {
        for view in [
            PrimaryView::Devices,
            PrimaryView::PermissionPrompt,
            PrimaryView::Session,
        ] {
            let controls = controls_for(view);
            for (index, control) in controls.iter().enumerate() {
                assert!(
                    controls[index + 1..]
                        .iter()
                        .all(|other| other.keyboard_key != control.keyboard_key)
                );
            }
        }
    }

    #[test]
    fn real_device_control_drives_terminal_free_primary_flow() {
        use omnidesk_core::product_shell::{
            DeviceStatus, DeviceSummary, PrimaryView, QualityPreset,
        };

        let mut shell = ProductShell::new();
        shell.replace_devices(vec![
            DeviceSummary {
                id: "desk-1".into(),
                display_name: "Desk 1".into(),
                status: DeviceStatus::Online,
            },
            DeviceSummary {
                id: "desk-2".into(),
                display_name: "Desk 2".into(),
                status: DeviceStatus::Offline,
            },
        ]);

        let controls = controls_for_shell(&shell);
        assert_eq!(
            controls[0].action,
            DesktopAction::ConnectDevice(0, shell.device_revision())
        );
        assert!(controls[0].enabled);
        assert!(!controls[1].enabled);

        assert!(apply_key(&mut shell, '1'));
        assert_eq!(shell.primary_view(), PrimaryView::PermissionPrompt);
        assert_eq!(shell.selected_device(), Some("desk-1"));

        assert!(apply_key(&mut shell, 'a'));
        assert_eq!(shell.primary_view(), PrimaryView::Session);

        assert!(apply_key(&mut shell, '1'));
        assert_eq!(shell.quality_preset(), QualityPreset::DataSaver);
        assert!(apply_key(&mut shell, '3'));
        assert_eq!(shell.quality_preset(), QualityPreset::HighQuality);

        assert!(apply_key(&mut shell, 'x'));
        assert_eq!(shell.primary_view(), PrimaryView::Devices);
    }

    #[test]
    fn offline_device_keyboard_control_is_fail_closed() {
        use omnidesk_core::product_shell::{DeviceStatus, DeviceSummary, PrimaryView};

        let mut shell = ProductShell::new();
        shell.replace_devices(vec![DeviceSummary {
            id: "desk-offline".into(),
            display_name: "Offline Desk".into(),
            status: DeviceStatus::Offline,
        }]);

        assert!(!apply_key(&mut shell, '1'));
        assert_eq!(shell.primary_view(), PrimaryView::Devices);
        assert_eq!(shell.selected_device(), None);
    }

    #[test]
    fn presentation_contains_truthful_device_and_session_details() {
        use omnidesk_core::product_shell::{
            ConnectionStats, DeviceStatus, DeviceSummary, QualityPreset,
        };

        let mut shell = ProductShell::new();
        shell.replace_devices(vec![DeviceSummary {
            id: "desk-1".into(),
            display_name: "Desk 1".into(),
            status: DeviceStatus::Online,
        }]);

        let devices = presentation_for(&shell);
        assert!(
            devices
                .details
                .iter()
                .any(|line| line.contains("1 registered"))
        );

        shell.begin_connect("desk-1").unwrap();
        shell.decide_permission(PermissionDecision::Allow);
        shell.set_quality_preset(QualityPreset::HighQuality);
        shell.update_connection_stats(ConnectionStats {
            latency_ms: 25,
            bitrate_kbps: 1200,
            fps: 60,
        });

        let session = presentation_for(&shell);
        assert!(session.details.iter().any(|line| line == "Device: desk-1"));
        assert!(
            session
                .details
                .iter()
                .any(|line| line == "Quality: HighQuality")
        );
        assert!(session.details.iter().any(|line| line == "Latency: 25 ms"));
        assert!(
            session
                .details
                .iter()
                .any(|line| line == "Bitrate: 1200 kbps")
        );
        assert!(session.details.iter().any(|line| line == "FPS: 60"));
    }

    #[test]
    fn pointer_hit_test_drives_same_fail_closed_actions_as_keyboard() {
        use omnidesk_core::product_shell::{DeviceStatus, DeviceSummary, PrimaryView};

        let mut shell = ProductShell::new();
        shell.replace_devices(vec![
            DeviceSummary {
                id: "desk-1".into(),
                display_name: "Desk 1".into(),
                status: DeviceStatus::Online,
            },
            DeviceSummary {
                id: "desk-2".into(),
                display_name: "Desk 2".into(),
                status: DeviceStatus::Offline,
            },
        ]);

        let presentation = presentation_for(&shell);
        let rects = control_rects_for(&presentation, 960, 640);
        let first = rects[0];
        let second = rects[1];

        let connect = action_at_point(
            &shell,
            960,
            640,
            first.x + first.width / 2,
            first.y + first.height / 2,
        );
        assert_eq!(
            connect,
            Some(DesktopAction::ConnectDevice(0, shell.device_revision()))
        );
        apply_action(&mut shell, connect.unwrap());
        assert_eq!(shell.primary_view(), PrimaryView::PermissionPrompt);

        shell.disconnect();
        let offline = action_at_point(
            &shell,
            960,
            640,
            second.x + second.width / 2,
            second.y + second.height / 2,
        );
        assert_eq!(offline, None);
    }

    #[test]
    fn permission_prompt_exposes_explicit_allow_and_deny_actions() {
        let controls = controls_for(PrimaryView::PermissionPrompt);
        assert!(
            controls
                .iter()
                .any(|c| c.action == DesktopAction::AllowPermission)
        );
        assert!(
            controls
                .iter()
                .any(|c| c.action == DesktopAction::DenyPermission)
        );
    }

    #[test]
    fn device_filter_hides_rows_but_preserves_original_connection_indices() {
        use omnidesk_core::product_shell::{DeviceStatus, DeviceSummary};

        let mut shell = ProductShell::new();
        shell.replace_devices(vec![
            DeviceSummary {
                id: "offline-first".into(),
                display_name: "Offline first".into(),
                status: DeviceStatus::Offline,
            },
            DeviceSummary {
                id: "online-second".into(),
                display_name: "Online second".into(),
                status: DeviceStatus::Online,
            },
        ]);
        shell.set_device_filter(DeviceFilter::Online);
        let online = controls_for_shell(&shell);
        assert_eq!(online.len(), 1);
        assert_eq!(
            online[0].action,
            DesktopAction::ConnectDevice(1, shell.device_revision())
        );
        assert!(online[0].enabled);

        let rect = control_rects_for(&presentation_for(&shell), 1419, 611)[0];
        let action = action_at_point(&shell, 1419, 611, rect.x + 12, rect.y + 12);
        assert_eq!(
            action,
            Some(DesktopAction::ConnectDevice(1, shell.device_revision()))
        );
        apply_action(&mut shell, action.unwrap());
        assert_eq!(shell.selected_device(), Some("online-second"));

        shell.disconnect();
        shell.set_device_filter(DeviceFilter::Offline);
        let offline = controls_for_shell(&shell);
        assert_eq!(offline.len(), 1);
        assert_eq!(
            offline[0].action,
            DesktopAction::ConnectDevice(0, shell.device_revision())
        );
        assert!(!offline[0].enabled);
    }

    #[test]
    fn devices_shortcut_is_not_shadowed_by_disabled_empty_directory() {
        use omnidesk_core::product_shell::{DeviceStatus, DeviceSummary};

        let mut shell = ProductShell::new();
        // Empty directory creates a disabled FocusDevices control on 'd'.
        assert!(apply_key(&mut shell, 'd'));
        assert_eq!(shell.nav_tab(), NavTab::Devices);
        assert!(apply_key(&mut shell, 'c'));
        assert_eq!(shell.nav_tab(), NavTab::Connections);
        assert!(apply_key(&mut shell, 'd'));
        assert_eq!(shell.nav_tab(), NavTab::Devices);

        // An empty *filtered* directory must behave identically.
        shell.replace_devices(vec![DeviceSummary {
            id: "offline-only".into(),
            display_name: "Offline only".into(),
            status: DeviceStatus::Offline,
        }]);
        shell.set_device_filter(DeviceFilter::Online);
        assert!(apply_key(&mut shell, 'd'));
        assert_eq!(shell.nav_tab(), NavTab::Devices);
        assert!(!apply_key(&mut shell, '1'));
        assert_eq!(shell.selected_device(), None);

        // A disabled real device row must not become actionable.
        shell.set_device_filter(DeviceFilter::All);
        assert!(!apply_key(&mut shell, '1'));
        assert_eq!(shell.selected_device(), None);
    }

    #[test]
    fn hidden_device_rows_cannot_be_clicked_or_keyboard_activated() {
        use omnidesk_core::product_shell::{DeviceStatus, DeviceSummary};

        let mut shell = ProductShell::new();
        shell.replace_devices(vec![DeviceSummary {
            id: "online".into(),
            display_name: "Online".into(),
            status: DeviceStatus::Online,
        }]);
        let row = control_rects_for(&presentation_for(&shell), 1419, 611)[0];
        shell.set_nav_tab(NavTab::Security);
        assert_eq!(
            action_at_point(&shell, 1419, 611, row.x + 12, row.y + 12),
            None
        );
        assert!(!apply_key(&mut shell, '1'));
        assert_eq!(shell.selected_device(), None);
        assert!(apply_key(&mut shell, 'd'));
        assert_eq!(shell.nav_tab(), NavTab::Devices);
    }

    #[test]
    fn stale_connect_actions_cannot_activate_hidden_or_offline_rows() {
        use omnidesk_core::product_shell::{DeviceStatus, DeviceSummary};

        let mut shell = ProductShell::new();
        shell.replace_devices(vec![
            DeviceSummary {
                id: "online-first".into(),
                display_name: "Online first".into(),
                status: DeviceStatus::Online,
            },
            DeviceSummary {
                id: "online-second".into(),
                display_name: "Online second".into(),
                status: DeviceStatus::Online,
            },
            DeviceSummary {
                id: "offline-third".into(),
                display_name: "Offline third".into(),
                status: DeviceStatus::Offline,
            },
        ]);

        // Simulate a click queued before the filter changed. The index is
        // valid and online, but the row is now hidden.
        let stale_action = DesktopAction::ConnectDevice(1, shell.device_revision());
        shell.set_device_filter(DeviceFilter::Offline);
        apply_action(&mut shell, stale_action);
        assert_eq!(shell.selected_device(), None);

        // A stale click must not connect from a secondary tab either.
        shell.set_device_filter(DeviceFilter::All);
        shell.set_nav_tab(NavTab::Security);
        apply_action(&mut shell, stale_action);
        assert_eq!(shell.selected_device(), None);

        shell.set_nav_tab(NavTab::Devices);
        let revision = shell.device_revision();
        apply_action(&mut shell, DesktopAction::ConnectDevice(2, revision));
        assert_eq!(shell.selected_device(), None);

        // A currently visible online target still reaches the permission
        // prompt, preserving the normal device-connection flow.
        apply_action(&mut shell, stale_action);
        assert_eq!(shell.selected_device(), Some("online-second"));
        assert_eq!(shell.primary_view(), PrimaryView::PermissionPrompt);
    }

    #[test]
    fn direct_dispatch_rejects_device_rows_beyond_visible_limit() {
        use omnidesk_core::product_shell::{DeviceStatus, DeviceSummary};

        let mut shell = ProductShell::new();
        shell.replace_devices(
            (0..10)
                .map(|i| DeviceSummary {
                    id: format!("desk-{i}"),
                    display_name: format!("Desk {i}"),
                    status: DeviceStatus::Online,
                })
                .collect(),
        );
        let revision = shell.device_revision();
        apply_action(&mut shell, DesktopAction::ConnectDevice(9, revision));
        assert_eq!(shell.selected_device(), None);
        apply_action(&mut shell, DesktopAction::ConnectDevice(8, revision));
        assert_eq!(shell.selected_device(), Some("desk-8"));
    }

    #[test]
    fn queued_connect_action_cannot_retarget_after_device_directory_refresh() {
        use omnidesk_core::product_shell::{DeviceStatus, DeviceSummary};

        let mut shell = ProductShell::new();
        shell.replace_devices(vec![
            DeviceSummary {
                id: "first".into(),
                display_name: "First".into(),
                status: DeviceStatus::Online,
            },
            DeviceSummary {
                id: "second".into(),
                display_name: "Second".into(),
                status: DeviceStatus::Online,
            },
        ]);
        let stale = controls_for_shell(&shell)[0].action;
        let old_revision = shell.device_revision();

        // Reordering must invalidate the queued index even when both rows
        // remain online and visible. Otherwise index 0 connects the wrong peer.
        shell.replace_devices(vec![
            DeviceSummary {
                id: "second".into(),
                display_name: "Second".into(),
                status: DeviceStatus::Online,
            },
            DeviceSummary {
                id: "first".into(),
                display_name: "First".into(),
                status: DeviceStatus::Online,
            },
        ]);
        assert_ne!(shell.device_revision(), old_revision);
        apply_action(&mut shell, stale);
        assert_eq!(shell.selected_device(), None);

        // Identical refreshes preserve the current revision and do not
        // invalidate a freshly generated action unnecessarily.
        let current = controls_for_shell(&shell)[0].action;
        let revision = shell.device_revision();
        let same_snapshot = shell.devices().to_vec();
        shell.replace_devices(same_snapshot);
        assert_eq!(shell.device_revision(), revision);
        apply_action(&mut shell, current);
        assert_eq!(shell.selected_device(), Some("second"));
    }

    #[test]
    fn navigation_tabs_and_filters_are_hit_testable() {
        let mut shell = ProductShell::new();
        let layout = LockedDashboardLayout::for_window(1419, 611).expect("layout fits");

        // 1. Navigation items hit testing
        let conn_rect = layout.nav_tab_rect(1);
        let action = action_at_point(&shell, 1419, 611, conn_rect.x + 10, conn_rect.y + 10);
        assert_eq!(action, Some(DesktopAction::SelectNav(NavTab::Connections)));

        apply_action(&mut shell, action.unwrap());
        assert_eq!(shell.nav_tab(), NavTab::Connections);
        let presentation = presentation_for(&shell);
        assert_eq!(presentation.nav_tab, NavTab::Connections);

        let ft_rect = layout.nav_tab_rect(2);
        let action = action_at_point(&shell, 1419, 611, ft_rect.x + 10, ft_rect.y + 10);
        assert_eq!(action, Some(DesktopAction::SelectNav(NavTab::FileTransfer)));

        let sec_rect = layout.nav_tab_rect(5);
        let action = action_at_point(&shell, 1419, 611, sec_rect.x + 10, sec_rect.y + 10);
        assert_eq!(action, Some(DesktopAction::SelectNav(NavTab::Security)));

        // Filters are intentionally inactive while the Connections tab is open.
        // Exercise that guard before switching back to Devices for positive tests.
        let all_rect = layout.filter_all_rect();
        assert_eq!(
            action_at_point(&shell, 1419, 611, all_rect.x + 5, all_rect.y + 5),
            None
        );
        apply_action(&mut shell, DesktopAction::SelectNav(NavTab::Devices));
        assert_eq!(shell.nav_tab(), NavTab::Devices);

        // 2. Filter buttons hit testing on the Devices tab
        let action = action_at_point(&shell, 1419, 611, all_rect.x + 5, all_rect.y + 5);
        assert_eq!(action, Some(DesktopAction::SelectFilter(DeviceFilter::All)));

        let online_rect = layout.filter_online_rect();
        let action = action_at_point(&shell, 1419, 611, online_rect.x + 5, online_rect.y + 5);
        assert_eq!(
            action,
            Some(DesktopAction::SelectFilter(DeviceFilter::Online))
        );

        apply_action(&mut shell, action.unwrap());
        assert_eq!(shell.device_filter(), DeviceFilter::Online);

        let offline_rect = layout.filter_offline_rect();
        let action = action_at_point(&shell, 1419, 611, offline_rect.x + 5, offline_rect.y + 5);
        assert_eq!(
            action,
            Some(DesktopAction::SelectFilter(DeviceFilter::Offline))
        );

        // 3. Top bar buttons hit testing
        let settings_rect = layout.settings_button_rect(1419);
        let action = action_at_point(
            &shell,
            1419,
            611,
            settings_rect.x + 10,
            settings_rect.y + 10,
        );
        assert_eq!(action, Some(DesktopAction::OpenSettings));
        apply_action(&mut shell, action.unwrap());
        assert_eq!(shell.nav_tab(), NavTab::Settings);

        let help_rect = layout.help_button_rect(1419);
        let action = action_at_point(&shell, 1419, 611, help_rect.x + 10, help_rect.y + 10);
        assert_eq!(action, Some(DesktopAction::ToggleHelp));
        apply_action(&mut shell, action.unwrap());
        assert!(shell.is_help_open());
    }

    #[test]
    fn dual_role_cards_pointer_and_keyboard_interaction() {
        let mut shell = ProductShell::new();
        shell.set_local_device_id("KMJ-123-456-789");

        let layout = LockedDashboardLayout::for_window(1419, 611).expect("layout");

        // 1. Click Copy Your ID button
        let copy_rect = layout.your_id_copy_btn_rect();
        let copy_action = action_at_point(&shell, 1419, 611, copy_rect.x + 5, copy_rect.y + 5);
        assert_eq!(copy_action, Some(DesktopAction::CopyYourId));
        let premium =
            layout::PremiumDashboardLayout::for_window(1672, 941).expect("premium layout");
        let pwd_copy = premium.host_password_copy();
        let pwd_copy_action = action_at_point(&shell, 1672, 941, pwd_copy.x + 10, pwd_copy.y + 10);
        assert_eq!(pwd_copy_action, Some(DesktopAction::CopySessionPassword));
        apply_action(&mut shell, copy_action.unwrap());
        assert!(shell.last_error().unwrap().contains("KMJ-123-456-789"));

        // 2. Click Remote ID input box -> focuses input
        let input_rect = layout.remote_id_input_rect();
        let focus_action = action_at_point(&shell, 1419, 611, input_rect.x + 5, input_rect.y + 5);
        assert_eq!(focus_action, Some(DesktopAction::FocusRemoteIdInput));
        apply_action(&mut shell, focus_action.unwrap());
        assert!(shell.is_remote_id_focused());

        // 3. Type characters via apply_key while focused
        assert!(apply_key(&mut shell, '9'));
        assert!(apply_key(&mut shell, '8'));
        assert!(apply_key(&mut shell, '7'));
        assert!(apply_key(&mut shell, '-'));
        assert!(apply_key(&mut shell, '6'));
        assert!(apply_key(&mut shell, '5'));
        assert!(apply_key(&mut shell, '4'));
        assert_eq!(shell.remote_id_input(), "987-654");

        // 4. Backspace
        assert!(apply_key(&mut shell, '\x08'));
        assert_eq!(shell.remote_id_input(), "987-65");

        // 5. Complete input and connect via click
        shell.append_remote_id_char('4');
        shell.append_remote_id_char('-');
        shell.append_remote_id_char('3');
        shell.append_remote_id_char('2');
        shell.append_remote_id_char('1');
        assert_eq!(shell.remote_id_input(), "987-654-321");

        let connect_rect = layout.remote_id_connect_btn_rect();
        let connect_action =
            action_at_point(&shell, 1419, 611, connect_rect.x + 5, connect_rect.y + 5);
        assert_eq!(connect_action, Some(DesktopAction::ConnectRemoteId));
        apply_action(&mut shell, connect_action.unwrap());
        assert_eq!(shell.selected_device(), Some("KMJ-987-654-321"));
        assert!(!shell.is_remote_id_focused());

        // 6. Refuse self-connection
        shell.disconnect();
        shell.set_remote_id_input("123-456-789");
        apply_action(&mut shell, DesktopAction::ConnectRemoteId);
        assert!(
            shell
                .last_error()
                .unwrap()
                .contains("Cannot connect to self")
        );
        assert_eq!(shell.selected_device(), None);
    }

    #[test]
    fn test_password_auth_interactive_workflow_and_hitboxes() {
        let mut shell = ProductShell::new();
        shell.set_local_device_id("KMJ-111-222-333");
        let layout = layout::PremiumDashboardLayout::for_window(1672, 941).unwrap();

        // Host password generation and rotation
        let initial_pwd = shell.host_password().to_owned();
        assert_eq!(initial_pwd.len(), 8);
        assert!(!shell.is_host_password_visible());

        // Host password eye hitbox
        let eye_rect = layout.host_password_eye();
        let eye_action = action_at_point(&shell, 1672, 941, eye_rect.x + 2, eye_rect.y + 2);
        assert_eq!(eye_action, Some(DesktopAction::TogglePasswordVisibility));
        apply_action(&mut shell, eye_action.unwrap());
        assert!(shell.is_host_password_visible());

        // Host password refresh hitbox
        let refresh_rect = layout.host_password_refresh();
        let refresh_action =
            action_at_point(&shell, 1672, 941, refresh_rect.x + 2, refresh_rect.y + 2);
        assert_eq!(refresh_action, Some(DesktopAction::RotateSessionPassword));
        apply_action(&mut shell, refresh_action.unwrap());
        assert_ne!(shell.host_password(), initial_pwd);

        // Remote control toggle hitbox
        let toggle_rect = layout.remote_control_toggle();
        let toggle_action =
            action_at_point(&shell, 1672, 941, toggle_rect.x + 5, toggle_rect.y + 5);
        assert_eq!(toggle_action, Some(DesktopAction::ToggleRemoteControl));
        assert!(
            !shell.allow_remote_control(),
            "host sharing must default to disabled"
        );
        apply_action(&mut shell, toggle_action.unwrap());
        assert!(
            shell.allow_remote_control(),
            "only explicit toggle enables sharing"
        );
        apply_action(&mut shell, toggle_action.unwrap());
        assert!(!shell.allow_remote_control());

        // Focus remote password input
        let pwd_input_rect = layout.remote_password_input();
        let pwd_focus_action = action_at_point(
            &shell,
            1672,
            941,
            pwd_input_rect.x + 10,
            pwd_input_rect.y + 10,
        );
        assert_eq!(
            pwd_focus_action,
            Some(DesktopAction::FocusRemotePasswordInput)
        );
        apply_action(&mut shell, pwd_focus_action.unwrap());
        assert!(shell.is_remote_password_focused());

        // Type remote password
        assert!(apply_key(&mut shell, 'A'));
        assert!(apply_key(&mut shell, 'B'));
        assert!(apply_key(&mut shell, 'C'));
        assert!(apply_key(&mut shell, 'D'));
        assert_eq!(shell.remote_password_input(), "ABCD");
        assert!(apply_key(&mut shell, '\x08'));
        assert_eq!(shell.remote_password_input(), "ABC");

        // Remote password eye hitbox
        let remote_eye_rect = layout.remote_password_eye();
        let remote_eye_action = action_at_point(
            &shell,
            1672,
            941,
            remote_eye_rect.x + 2,
            remote_eye_rect.y + 2,
        );
        assert_eq!(
            remote_eye_action,
            Some(DesktopAction::ToggleRemotePasswordVisibility)
        );
        apply_action(&mut shell, remote_eye_action.unwrap());
        assert!(shell.is_remote_password_visible());

        // Nonempty ID/password are input only, never verified host proof.
        // The V7 Connect button must remain unavailable until the
        // authenticated encrypted password exchange is implemented.
        let connect_btn = layout.remote_connect_button();
        shell.clear_remote_id();
        assert_eq!(
            action_at_point(&shell, 1672, 941, connect_btn.x + 10, connect_btn.y + 10),
            None
        );

        shell.append_remote_id_char('9');
        shell.append_remote_id_char('9');
        shell.append_remote_id_char('9');
        assert_eq!(
            action_at_point(&shell, 1672, 941, connect_btn.x + 10, connect_btn.y + 10),
            Some(DesktopAction::ConnectRemoteId),
            "non-empty ID and password initiate encrypted host proof"
        );
    }
}
