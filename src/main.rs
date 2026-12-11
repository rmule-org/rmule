#![allow(unexpected_cfgs)]
#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

use gpui_kit::*;
use rmule::ipc::client::IpcClient;
use rmule::ui::RMuleApp;

actions!(rmule, [Quit]);

// Bundle only the SVG icons actually used by rMule and its active GPUI Kit controls
// instead of embedding the entire icon catalog.
gpui_kit::assets::icon_assets!(
    RMuleIcons,
    [
        ArrowDown,
        ArrowRight,
        ChartPie,
        Check,
        ChevronDown,
        CircleCheck,
        CircleX,
        Close,
        Copy,
        Delete,
        ExternalLink,
        Eye,
        EyeOff,
        File,
        Folder,
        FolderOpen,
        Globe,
        HardDrive,
        Info,
        Moon,
        Network,
        Pause,
        Play,
        Plus,
        Search,
        Settings,
        Square,
        Star,
        Sun,
        TriangleAlert,
        User,
    ]
);

struct RMuleAssets;

impl AssetSource for RMuleAssets {
    fn load(&self, path: &str) -> Result<Option<std::borrow::Cow<'static, [u8]>>> {
        if path == "icons/rmule-icon-96.png" {
            return Ok(Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/rmule-icon-96.png"
            ))));
        }
        RMuleIcons.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut list = RMuleIcons.list(path)?;
        let custom = "icons/rmule-icon-96.png";
        if custom.starts_with(path) {
            list.push(custom.into());
        }
        Ok(list)
    }
}

fn open_rmule_window(ipc: IpcClient, cx: &mut App) {
    let bounds = Bounds::centered(None, size(px(1280.0), px(820.0)), cx);
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        titlebar: Some(TitlebarOptions {
            title: Some("rMule — Rust GPUI Kit eD2K / Kad Client".into()),
            ..Default::default()
        }),
        window_min_size: Some(size(px(960.0), px(640.0))),
        app_id: Some("org.rmule.rMule".to_string()),
        ..Default::default()
    };

    gpui_kit::open_window(options, cx, move |window, cx| {
        cx.new(|cx| RMuleApp::new_with_ipc(ipc, window, cx))
    })
    .detach_and_log_err(cx);
}

fn main() {
    // Support `rmule --remote <HOST:PORT> --password <SECRET>` (aMuleGUI-style remote launch)
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut remote_target: Option<(String, u16)> = None;
    let mut remote_password = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--remote" if i + 1 < args.len() => {
                let raw = &args[i + 1];
                let (h, p) = match raw.rsplit_once(':') {
                    Some((host, port_s)) => (host.to_string(), port_s.parse().unwrap_or(4712)),
                    None => (raw.clone(), 4712),
                };
                remote_target = Some((h, p));
                i += 2;
            }
            "--password" if i + 1 < args.len() => {
                remote_password = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }
    let initial_ipc = match remote_target {
        Some((host, port)) => IpcClient::remote(host, port, remote_password),
        None => IpcClient::default(),
    };

    gpui_kit::application()
        .with_assets(RMuleAssets)
        .run(move |cx| {
            gpui_kit::init(cx);
            cx.on_action(|_: &Quit, cx| cx.quit());

            #[cfg(target_os = "macos")]
            {
                macos_shell::install_dock_icon_and_tray(initial_ipc.clone(), cx);
            }

            #[cfg(not(target_os = "macos"))]
            {
                let (tray_tx, tray_rx) = std::sync::mpsc::channel::<TrayCommand>();
                let tray_installed = {
                    #[cfg(target_os = "linux")]
                    {
                        linux_shell::spawn_tray(tray_tx)
                    }
                    #[cfg(target_os = "windows")]
                    {
                        windows_shell::spawn_tray(tray_tx)
                    }
                    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
                    {
                        let _ = tray_tx;
                        false
                    }
                };

                let ipc_loop = initial_ipc.clone();
                cx.spawn(async move |cx: &mut AsyncApp| {
                    let rx = std::sync::Arc::new(std::sync::Mutex::new(tray_rx));
                    loop {
                        let rx_bg = rx.clone();
                        let cmd = cx
                            .background_executor()
                            .spawn(async move { rx_bg.lock().ok()?.recv().ok() })
                            .await;
                        let Some(cmd) = cmd else {
                            break;
                        };
                        match cmd {
                            TrayCommand::OpenWindow => {
                                let ipc = ipc_loop.clone();
                                let _ = cx.update(|cx| {
                                    if let Some(win) = cx.windows().first().copied() {
                                        let _ =
                                            win.update(cx, |_, window, _| window.activate_window());
                                    } else {
                                        open_rmule_window(ipc, cx);
                                    }
                                });
                            }
                            TrayCommand::OnlyRmuled => {
                                let _ = cx.update(|cx| cx.quit());
                                break;
                            }
                            TrayCommand::QuitAll => {
                                let ipc = ipc_loop.clone();
                                let _ = ipc.call(rmule::ipc::protocol::RpcRequest::Shutdown);
                                let _ = cx.update(|cx| cx.quit());
                                break;
                            }
                        }
                    }
                })
                .detach();

                if !tray_installed {
                    cx.on_window_closed(|cx: &mut App, _| {
                        if cx.windows().is_empty() {
                            cx.quit();
                        }
                    })
                    .detach();
                }
            }

            open_rmule_window(initial_ipc.clone(), cx);
        });
}

#[cfg(target_os = "macos")]
mod macos_shell {
    use super::open_rmule_window;
    use cocoa::appkit::{
        NSApp, NSApplication, NSMenu, NSMenuItem, NSStatusBar, NSStatusItem,
        NSVariableStatusItemLength,
    };
    use cocoa::base::{NO, YES, id, nil};
    use cocoa::foundation::{NSData, NSSize, NSString};
    use gpui_kit::{App, AsyncApp};
    use objc::declare::ClassDecl;
    use objc::runtime::{Class, Object, Sel};
    use objc::{class, msg_send, sel, sel_impl};
    use rmule::ipc::client::IpcClient;
    use rmule::ipc::protocol::{RpcRequest, RpcResponse};
    use rmule::model::format_speed;
    use std::cell::RefCell;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicPtr, Ordering};

    const APP_ICON_PNG: &[u8] = include_bytes!("../assets/rmule-app-icon.png");
    const TRAY_ICON_PNG: &[u8] = include_bytes!("../assets/rmule-tray-96.png");

    static STATUS_MENU_ITEM: AtomicPtr<Object> = AtomicPtr::new(std::ptr::null_mut());
    static DEFAULT_IPC: OnceLock<IpcClient> = OnceLock::new();
    thread_local! {
        static ASYNC_APP: RefCell<Option<AsyncApp>> = const { RefCell::new(None) };
    }

    fn fetch_status_summary() -> String {
        let client = DEFAULT_IPC.get().cloned().unwrap_or_default();
        match client.call(RpcRequest::GetState) {
            Ok(RpcResponse::State { snapshot, .. }) => {
                let dl: u64 = snapshot.downloads.iter().map(|d| d.speed_bps).sum();
                let ul: u64 = snapshot.uploads.iter().map(|u| u.speed_bps).sum();
                format!(
                    "eD2K: {} | Kad: {} | ↓ {} ↑ {} | {} dl",
                    snapshot.ed2k_state.label(),
                    snapshot.kad_state.label(),
                    format_speed(dl),
                    format_speed(ul),
                    snapshot.downloads.len()
                )
            }
            _ => "rmuled: Not running".to_string(),
        }
    }

    extern "C" fn on_menu_will_open(_this: &Object, _cmd: Sel, _menu: id) {
        let ptr = STATUS_MENU_ITEM.load(Ordering::Acquire);
        if !ptr.is_null() {
            let summary = fetch_status_summary();
            unsafe {
                let title = NSString::alloc(nil).init_str(&summary);
                let _: () = msg_send![ptr, setTitle: title];
            }
        }
    }

    extern "C" fn on_open_window(_this: &Object, _cmd: Sel, _sender: id) {
        unsafe {
            let app = NSApp();
            let _: () = msg_send![app, activateIgnoringOtherApps: YES];
        }
        let ipc = DEFAULT_IPC.get().cloned().unwrap_or_default();
        ASYNC_APP.with(|cell| {
            if let Some(async_app) = cell.borrow().as_ref() {
                let _ = async_app.update(|cx| {
                    if let Some(win) = cx.windows().first().copied() {
                        let _ = win.update(cx, |_, window, _| window.activate_window());
                    } else {
                        open_rmule_window(ipc, cx);
                    }
                });
            }
        });
    }

    extern "C" fn on_toggle_connect(_this: &Object, _cmd: Sel, _sender: id) {
        let client = DEFAULT_IPC.get().cloned().unwrap_or_default();
        std::thread::spawn(move || {
            if client.ensure_daemon_running().is_ok() {
                let _ = client.call(RpcRequest::ToggleConnectAll {
                    preferred_server_id: None,
                });
            }
        });
    }

    extern "C" fn on_only_rmuled(_this: &Object, _cmd: Sel, _sender: id) {
        // Exit GUI & tray completely (freeing ~85 MB AppKit/Metal RAM) while rmuled stays alive
        let mut quit_ok = false;
        ASYNC_APP.with(|cell| {
            if let Some(async_app) = cell.borrow().as_ref() {
                async_app.update(|cx| cx.quit());
                quit_ok = true;
            }
        });
        if !quit_ok {
            std::process::exit(0);
        }
    }

    extern "C" fn on_quit_all(_this: &Object, _cmd: Sel, _sender: id) {
        let client = DEFAULT_IPC.get().cloned().unwrap_or_default();
        let _ = client.call(RpcRequest::Shutdown);
        let mut quit_ok = false;
        ASYNC_APP.with(|cell| {
            if let Some(async_app) = cell.borrow().as_ref() {
                async_app.update(|cx| cx.quit());
                quit_ok = true;
            }
        });
        if !quit_ok {
            std::process::exit(0);
        }
    }

    fn register_delegate_class() -> &'static Class {
        if let Some(existing) = Class::get("RMuleEmbeddedTrayDelegate") {
            return existing;
        }
        let mut decl = ClassDecl::new("RMuleEmbeddedTrayDelegate", class!(NSObject))
            .expect("register RMuleEmbeddedTrayDelegate");
        unsafe {
            decl.add_method(
                sel!(menuWillOpen:),
                on_menu_will_open as extern "C" fn(&Object, Sel, id),
            );
            decl.add_method(
                sel!(openWindow:),
                on_open_window as extern "C" fn(&Object, Sel, id),
            );
            decl.add_method(
                sel!(toggleConnect:),
                on_toggle_connect as extern "C" fn(&Object, Sel, id),
            );
            decl.add_method(
                sel!(onlyRmuled:),
                on_only_rmuled as extern "C" fn(&Object, Sel, id),
            );
            decl.add_method(
                sel!(quitAll:),
                on_quit_all as extern "C" fn(&Object, Sel, id),
            );
        }
        decl.register()
    }

    pub fn install_dock_icon_and_tray(ipc: IpcClient, cx: &mut App) {
        let _ = DEFAULT_IPC.set(ipc);
        let async_app = cx.to_async();
        ASYNC_APP.with(|cell| *cell.borrow_mut() = Some(async_app));

        unsafe {
            let app = NSApp();

            // 1. Set Dock & Cmd+Tab Mule icon
            let dock_data = NSData::dataWithBytes_length_(
                nil,
                APP_ICON_PNG.as_ptr() as *const std::ffi::c_void,
                APP_ICON_PNG.len() as u64,
            );
            let dock_img: id = msg_send![class!(NSImage), alloc];
            let dock_img: id = msg_send![dock_img, initWithData: dock_data];
            if dock_img != nil {
                app.setApplicationIconImage_(dock_img);
            }

            // 2. Install embedded NSStatusBar menu bar icon (zero extra process!)
            let delegate_cls = register_delegate_class();
            let delegate: id = msg_send![delegate_cls, new];

            let status_bar = NSStatusBar::systemStatusBar(nil);
            let status_item = status_bar.statusItemWithLength_(NSVariableStatusItemLength);
            // Retain status_item & delegate for the lifetime of the app
            let _: id = msg_send![status_item, retain];
            let _: id = msg_send![delegate, retain];

            let button: id = msg_send![status_item, button];
            if button != nil {
                let data = NSData::dataWithBytes_length_(
                    nil,
                    TRAY_ICON_PNG.as_ptr() as *const std::ffi::c_void,
                    TRAY_ICON_PNG.len() as u64,
                );
                let img: id = msg_send![class!(NSImage), alloc];
                let img: id = msg_send![img, initWithData: data];
                if img != nil {
                    let _: () = msg_send![img, setSize: NSSize::new(21.0, 21.0)];
                    let _: () = msg_send![button, setImage: img];
                }
                let tooltip = NSString::alloc(nil).init_str("rMule — eD2K / Kad Client");
                let _: () = msg_send![button, setToolTip: tooltip];
            }

            let menu = NSMenu::new(nil);
            let _: () = msg_send![menu, setDelegate: delegate];

            let status_entry = NSMenuItem::alloc(nil).initWithTitle_action_keyEquivalent_(
                NSString::alloc(nil).init_str("rMule Daemon Ready"),
                Sel::from_ptr(std::ptr::null()),
                NSString::alloc(nil).init_str(""),
            );
            let _: () = msg_send![status_entry, setEnabled: NO];
            STATUS_MENU_ITEM.store(status_entry, Ordering::Release);
            menu.addItem_(status_entry);

            menu.addItem_(NSMenuItem::separatorItem(nil));

            let open_item = NSMenuItem::alloc(nil).initWithTitle_action_keyEquivalent_(
                NSString::alloc(nil).init_str("Open / Show rMule"),
                sel!(openWindow:),
                NSString::alloc(nil).init_str("o"),
            );
            let _: () = msg_send![open_item, setTarget: delegate];
            let _: () = msg_send![open_item, setEnabled: YES];
            menu.addItem_(open_item);

            menu.addItem_(NSMenuItem::separatorItem(nil));

            let only_daemon_item = NSMenuItem::alloc(nil).initWithTitle_action_keyEquivalent_(
                NSString::alloc(nil).init_str("Only rmuled"),
                sel!(onlyRmuled:),
                NSString::alloc(nil).init_str(""),
            );
            let _: () = msg_send![only_daemon_item, setTarget: delegate];
            menu.addItem_(only_daemon_item);

            let quit_item = NSMenuItem::alloc(nil).initWithTitle_action_keyEquivalent_(
                NSString::alloc(nil).init_str("Quit"),
                sel!(quitAll:),
                NSString::alloc(nil).init_str("q"),
            );
            let _: () = msg_send![quit_item, setTarget: delegate];
            menu.addItem_(quit_item);

            status_item.setMenu_(menu);
        }
    }
}

#[cfg(not(target_os = "macos"))]
#[derive(Debug, Clone, Copy)]
enum TrayCommand {
    OpenWindow,
    OnlyRmuled,
    QuitAll,
}

/// Linux system tray via dynamic `dlopen` of `libayatana-appindicator3` (or `libappindicator3`) + GTK3.
/// Zero extra Cargo dependencies; works on GNOME, KDE, XFCE, Wayland, and X11, and gracefully
/// falls back to normal window-close exit on minimal WMs without AppIndicator.
#[cfg(target_os = "linux")]
mod linux_shell {
    use super::TrayCommand;
    use std::ffi::{CString, c_char, c_int, c_uint, c_void};
    use std::sync::OnceLock;
    use std::sync::mpsc::Sender;

    const TRAY_ICON_PNG: &[u8] = include_bytes!("../assets/rmule-tray-96.png");
    static TRAY_TX: OnceLock<Sender<TrayCommand>> = OnceLock::new();

    extern "C" fn on_open(_item: *mut c_void, _data: *mut c_void) {
        if let Some(tx) = TRAY_TX.get() {
            let _ = tx.send(TrayCommand::OpenWindow);
        }
    }

    extern "C" fn on_only_rmuled(_item: *mut c_void, _data: *mut c_void) {
        if let Some(tx) = TRAY_TX.get() {
            let _ = tx.send(TrayCommand::OnlyRmuled);
        }
    }

    extern "C" fn on_quit_all(_item: *mut c_void, _data: *mut c_void) {
        if let Some(tx) = TRAY_TX.get() {
            let _ = tx.send(TrayCommand::QuitAll);
        }
    }

    unsafe fn open_any(names: &[&str]) -> *mut c_void {
        for name in names {
            if let Ok(c) = CString::new(*name) {
                let h = unsafe { libc::dlopen(c.as_ptr(), libc::RTLD_LAZY | libc::RTLD_GLOBAL) };
                if !h.is_null() {
                    return h;
                }
            }
        }
        std::ptr::null_mut()
    }

    unsafe fn sym(handle: *mut c_void, name: &str) -> Option<*mut c_void> {
        let c = CString::new(name).ok()?;
        let p = unsafe { libc::dlsym(handle, c.as_ptr()) };
        if p.is_null() { None } else { Some(p) }
    }

    pub fn spawn_tray(tx: Sender<TrayCommand>) -> bool {
        let _ = TRAY_TX.set(tx);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<bool>();

        std::thread::spawn(move || unsafe {
            let gtk = open_any(&["libgtk-3.so.0", "libgtk-3.so"]);
            let gobj = open_any(&["libgobject-2.0.so.0", "libgobject-2.0.so"]);
            let ind = open_any(&[
                "libayatana-appindicator3.so.1",
                "libappindicator3.so.1",
                "libayatana-appindicator3.so",
                "libappindicator3.so",
            ]);
            if gtk.is_null() || gobj.is_null() || ind.is_null() {
                let _ = ready_tx.send(false);
                return;
            }

            type GtkInitCheck = unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char) -> c_int;
            type GtkMain = unsafe extern "C" fn();
            type GtkMenuNew = unsafe extern "C" fn() -> *mut c_void;
            type GtkMenuItemNewWithLabel = unsafe extern "C" fn(*const c_char) -> *mut c_void;
            type GtkSeparatorMenuItemNew = unsafe extern "C" fn() -> *mut c_void;
            type GtkMenuShellAppend = unsafe extern "C" fn(*mut c_void, *mut c_void);
            type GtkWidgetShowAll = unsafe extern "C" fn(*mut c_void);
            type GSignalConnectData = unsafe extern "C" fn(
                *mut c_void,
                *const c_char,
                extern "C" fn(*mut c_void, *mut c_void),
                *mut c_void,
                *mut c_void,
                c_uint,
            ) -> usize;
            type AppIndicatorNew =
                unsafe extern "C" fn(*const c_char, *const c_char, c_int) -> *mut c_void;
            type AppIndicatorSetStatus = unsafe extern "C" fn(*mut c_void, c_int);
            type AppIndicatorSetMenu = unsafe extern "C" fn(*mut c_void, *mut c_void);
            type AppIndicatorSetTitle = unsafe extern "C" fn(*mut c_void, *const c_char);

            let (
                Some(p_init),
                Some(p_main),
                Some(p_menu_new),
                Some(p_item_new),
                Some(p_sep_new),
                Some(p_append),
                Some(p_show_all),
                Some(p_connect),
                Some(p_ind_new),
                Some(p_ind_status),
                Some(p_ind_menu),
            ) = (
                sym(gtk, "gtk_init_check"),
                sym(gtk, "gtk_main"),
                sym(gtk, "gtk_menu_new"),
                sym(gtk, "gtk_menu_item_new_with_label"),
                sym(gtk, "gtk_separator_menu_item_new"),
                sym(gtk, "gtk_menu_shell_append"),
                sym(gtk, "gtk_widget_show_all"),
                sym(gobj, "g_signal_connect_data"),
                sym(ind, "app_indicator_new"),
                sym(ind, "app_indicator_set_status"),
                sym(ind, "app_indicator_set_menu"),
            )
            else {
                let _ = ready_tx.send(false);
                return;
            };

            let gtk_init_check: GtkInitCheck = std::mem::transmute(p_init);
            let gtk_main: GtkMain = std::mem::transmute(p_main);
            let gtk_menu_new: GtkMenuNew = std::mem::transmute(p_menu_new);
            let gtk_menu_item_new_with_label: GtkMenuItemNewWithLabel =
                std::mem::transmute(p_item_new);
            let gtk_separator_menu_item_new: GtkSeparatorMenuItemNew =
                std::mem::transmute(p_sep_new);
            let gtk_menu_shell_append: GtkMenuShellAppend = std::mem::transmute(p_append);
            let gtk_widget_show_all: GtkWidgetShowAll = std::mem::transmute(p_show_all);
            let g_signal_connect_data: GSignalConnectData = std::mem::transmute(p_connect);
            let app_indicator_new: AppIndicatorNew = std::mem::transmute(p_ind_new);
            let app_indicator_set_status: AppIndicatorSetStatus = std::mem::transmute(p_ind_status);
            let app_indicator_set_menu: AppIndicatorSetMenu = std::mem::transmute(p_ind_menu);

            let mut argc: c_int = 0;
            let mut argv: *mut *mut c_char = std::ptr::null_mut();
            if gtk_init_check(&mut argc, &mut argv) == 0 {
                let _ = ready_tx.send(false);
                return;
            }

            // Write embedded PNG tray icon into rMule config dir for AppIndicator
            let icon_dir = rmule::storage::platform::default_rmule_config_dir();
            let _ = std::fs::create_dir_all(&icon_dir);
            let icon_file = icon_dir.join("rmule-tray.png");
            let _ = std::fs::write(&icon_file, TRAY_ICON_PNG);

            let id_c = CString::new("rmule").unwrap();
            let icon_c = CString::new(icon_file.to_string_lossy().as_ref()).unwrap();
            // APP_INDICATOR_CATEGORY_APPLICATION_STATUS = 0, APP_INDICATOR_STATUS_ACTIVE = 1
            let indicator = app_indicator_new(id_c.as_ptr(), icon_c.as_ptr(), 0);
            if indicator.is_null() {
                let _ = ready_tx.send(false);
                return;
            }
            if let Some(p_title) = sym(ind, "app_indicator_set_title") {
                let set_title: AppIndicatorSetTitle = std::mem::transmute(p_title);
                let title_c = CString::new("rMule").unwrap();
                set_title(indicator, title_c.as_ptr());
            }
            app_indicator_set_status(indicator, 1);

            let menu = gtk_menu_new();
            let sig_activate = CString::new("activate").unwrap();

            let lbl_open = CString::new("Open / Show rMule").unwrap();
            let item_open = gtk_menu_item_new_with_label(lbl_open.as_ptr());
            g_signal_connect_data(
                item_open,
                sig_activate.as_ptr(),
                on_open,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            );
            gtk_menu_shell_append(menu, item_open);
            gtk_menu_shell_append(menu, gtk_separator_menu_item_new());

            let lbl_only = CString::new("Only rmuled").unwrap();
            let item_only = gtk_menu_item_new_with_label(lbl_only.as_ptr());
            g_signal_connect_data(
                item_only,
                sig_activate.as_ptr(),
                on_only_rmuled,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            );
            gtk_menu_shell_append(menu, item_only);

            let lbl_quit = CString::new("Quit").unwrap();
            let item_quit = gtk_menu_item_new_with_label(lbl_quit.as_ptr());
            g_signal_connect_data(
                item_quit,
                sig_activate.as_ptr(),
                on_quit_all,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            );
            gtk_menu_shell_append(menu, item_quit);

            gtk_widget_show_all(menu);
            app_indicator_set_menu(indicator, menu);

            let _ = ready_tx.send(true);
            gtk_main();
        });

        ready_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap_or(false)
    }
}

/// Native Win32 system tray (`Shell_NotifyIconW`) using the embedded `rmule-app-icon.ico` (ID 1).
#[cfg(target_os = "windows")]
mod windows_shell {
    use super::TrayCommand;
    use std::ffi::c_void;
    use std::sync::OnceLock;
    use std::sync::mpsc::Sender;

    static TRAY_TX: OnceLock<Sender<TrayCommand>> = OnceLock::new();

    const WM_USER: u32 = 0x0400;
    const WM_TRAYICON: u32 = WM_USER + 1;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_LBUTTONDBLCLK: u32 = 0x0203;
    const WM_RBUTTONUP: u32 = 0x0205;
    const WM_COMMAND: u32 = 0x0111;
    const WM_DESTROY: u32 = 0x0002;
    const NIM_ADD: u32 = 0x0000_0000;
    const NIM_DELETE: u32 = 0x0000_0002;
    const NIF_MESSAGE: u32 = 0x0000_0001;
    const NIF_ICON: u32 = 0x0000_0002;
    const NIF_TIP: u32 = 0x0000_0004;
    const MF_STRING: u32 = 0x0000_0000;
    const MF_SEPARATOR: u32 = 0x0000_0800;
    const TPM_RIGHTBUTTON: u32 = 0x0002;
    const IDI_APPLICATION: usize = 32512;

    const CMD_OPEN: usize = 1001;
    const CMD_ONLY_RMULED: usize = 1002;
    const CMD_QUIT: usize = 1003;

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct Msg {
        hwnd: *mut c_void,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt: Point,
        l_private: u32,
    }

    #[repr(C)]
    struct WndClassW {
        style: u32,
        lpfn_wnd_proc: unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: *mut c_void,
        h_icon: *mut c_void,
        h_cursor: *mut c_void,
        hbr_background: *mut c_void,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[repr(C)]
    struct NotifyIconDataW {
        cb_size: u32,
        h_wnd: *mut c_void,
        u_id: u32,
        u_flags: u32,
        u_callback_message: u32,
        h_icon: *mut c_void,
        sz_tip: [u16; 128],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterClassW(lp_wnd_class: *const WndClassW) -> u16;
        fn CreateWindowExW(
            dw_ex_style: u32,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: u32,
            x: i32,
            y: i32,
            n_width: i32,
            n_height: i32,
            h_wnd_parent: *mut c_void,
            h_menu: *mut c_void,
            h_instance: *mut c_void,
            lp_param: *mut c_void,
        ) -> *mut c_void;
        fn DefWindowProcW(hwnd: *mut c_void, msg: u32, w: usize, l: isize) -> isize;
        fn GetMessageW(lp_msg: *mut Msg, hwnd: *mut c_void, min: u32, max: u32) -> i32;
        fn TranslateMessage(lp_msg: *const Msg) -> i32;
        fn DispatchMessageW(lp_msg: *const Msg) -> isize;
        fn LoadIconW(h_instance: *mut c_void, lp_icon_name: *const u16) -> *mut c_void;
        fn CreatePopupMenu() -> *mut c_void;
        fn AppendMenuW(h_menu: *mut c_void, flags: u32, id: usize, text: *const u16) -> i32;
        fn DestroyMenu(h_menu: *mut c_void) -> i32;
        fn GetCursorPos(lp_point: *mut Point) -> i32;
        fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
        fn TrackPopupMenu(
            h_menu: *mut c_void,
            u_flags: u32,
            x: i32,
            y: i32,
            n_reserved: i32,
            hwnd: *mut c_void,
            prc_rect: *const c_void,
        ) -> i32;
        fn PostQuitMessage(exit_code: i32);
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn Shell_NotifyIconW(dw_message: u32, lp_data: *const NotifyIconDataW) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: *mut c_void,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        match msg {
            WM_TRAYICON => {
                let ev = (l_param & 0xFFFF) as u32;
                if ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK {
                    if let Some(tx) = TRAY_TX.get() {
                        let _ = tx.send(TrayCommand::OpenWindow);
                    }
                } else if ev == WM_RBUTTONUP {
                    unsafe {
                        let menu = CreatePopupMenu();
                        if !menu.is_null() {
                            let s_open = wide("Open / Show rMule");
                            let s_only = wide("Only rmuled");
                            let s_quit = wide("Quit");
                            AppendMenuW(menu, MF_STRING, CMD_OPEN, s_open.as_ptr());
                            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
                            AppendMenuW(menu, MF_STRING, CMD_ONLY_RMULED, s_only.as_ptr());
                            AppendMenuW(menu, MF_STRING, CMD_QUIT, s_quit.as_ptr());

                            let mut pt = Point { x: 0, y: 0 };
                            GetCursorPos(&mut pt);
                            SetForegroundWindow(hwnd);
                            TrackPopupMenu(
                                menu,
                                TPM_RIGHTBUTTON,
                                pt.x,
                                pt.y,
                                0,
                                hwnd,
                                std::ptr::null(),
                            );
                            DestroyMenu(menu);
                        }
                    }
                }
                0
            }
            WM_COMMAND => {
                let cmd_id = w_param & 0xFFFF;
                if let Some(tx) = TRAY_TX.get() {
                    match cmd_id {
                        CMD_OPEN => {
                            let _ = tx.send(TrayCommand::OpenWindow);
                        }
                        CMD_ONLY_RMULED => {
                            let _ = tx.send(TrayCommand::OnlyRmuled);
                        }
                        CMD_QUIT => {
                            let _ = tx.send(TrayCommand::QuitAll);
                        }
                        _ => {}
                    }
                }
                0
            }
            WM_DESTROY => {
                unsafe { PostQuitMessage(0) };
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
        }
    }

    pub fn spawn_tray(tx: Sender<TrayCommand>) -> bool {
        let _ = TRAY_TX.set(tx);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<bool>();

        std::thread::spawn(move || unsafe {
            let h_instance = GetModuleHandleW(std::ptr::null());
            let class_name = wide("RMuleTrayHiddenWnd");
            let wc = WndClassW {
                style: 0,
                lpfn_wnd_proc: wnd_proc,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance,
                h_icon: std::ptr::null_mut(),
                h_cursor: std::ptr::null_mut(),
                hbr_background: std::ptr::null_mut(),
                lpsz_menu_name: std::ptr::null(),
                lpsz_class_name: class_name.as_ptr(),
            };
            RegisterClassW(&wc);

            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                h_instance,
                std::ptr::null_mut(),
            );
            if hwnd.is_null() {
                let _ = ready_tx.send(false);
                return;
            }

            // Load embedded icon resource ID 1 (from assets/rmule.rc), falling back to default app icon
            let mut h_icon = LoadIconW(h_instance, 1usize as *const u16);
            if h_icon.is_null() {
                h_icon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION as *const u16);
            }

            let mut tip = [0u16; 128];
            for (i, ch) in "rMule — eD2K / Kad Client".encode_utf16().take(127).enumerate() {
                tip[i] = ch;
            }

            let nid = NotifyIconDataW {
                cb_size: std::mem::size_of::<NotifyIconDataW>() as u32,
                h_wnd: hwnd,
                u_id: 1,
                u_flags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                u_callback_message: WM_TRAYICON,
                h_icon,
                sz_tip: tip,
            };
            let ok = Shell_NotifyIconW(NIM_ADD, &nid) != 0;
            let _ = ready_tx.send(ok);
            if !ok {
                return;
            }

            let mut msg: Msg = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        });

        ready_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap_or(false)
    }
}
