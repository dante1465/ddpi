use std::sync::Arc;

use muda::{Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, TrayIconBuilder};

use crate::tls_split::SplitMode;
use crate::{auto, discord, logger, updater, ProxyState, VERSION};

fn make_tray_icon() -> Option<Icon> {
    let rgba = include_bytes!("../assets/tray-icon.rgba").to_vec();
    Icon::from_rgba(rgba, 32, 32).ok()
}

#[cfg(not(target_os = "macos"))]
pub fn spawn_tray(state: Arc<ProxyState>, http_port: u16) {
    std::thread::spawn(move || {
        run_tray_on_current_thread(state, http_port);
    });
}

pub fn run_tray_on_current_thread(state: Arc<ProxyState>, http_port: u16) {
    #[cfg(target_os = "linux")]
    {
        if gtk::init().is_err() {
            logger::log_error("tray", "GTK init failed; continuing without tray icon");
            return;
        }
    }

    let menu = Menu::new();
    let status_item = MenuItem::new(format!("ddpi v{VERSION} (:{http_port})"), false, None);
    let sep1 = PredefinedMenuItem::separator();
    let launch_discord = MenuItem::new("Discord'u Aç", true, None);
    let launch_browser = MenuItem::new("Tarayıcıyı Aç", true, None);

    let mode_menu = Submenu::new("Mod", true);
    let m_rec32 = MenuItem::new("record-32", true, None);
    let m_sni = MenuItem::new("sni-split", true, None);
    let m_sni_small = MenuItem::new("sni-small", true, None);
    let m_rand = MenuItem::new("random-split", true, None);
    let m_combo = MenuItem::new("tls-tcp-combo", true, None);
    let _ = mode_menu.append_items(&[&m_rec32, &m_sni, &m_sni_small, &m_rand, &m_combo]);

    let rescan_item = MenuItem::new("Yeniden Tara", true, None);
    let other_menu = Submenu::new("Ayarlar", true);
    let open_log_item = MenuItem::new("Kayıtlar", true, None);
    let restore_item = MenuItem::new("Discord'u Sıfırla", true, None);
    let update_item = MenuItem::new("Güncelle", true, None);
    let lang_item = MenuItem::new("Language: English", true, None);
    let _ = other_menu.append_items(&[&open_log_item, &restore_item, &update_item, &lang_item]);

    let sep2 = PredefinedMenuItem::separator();
    let exit_item = MenuItem::new("Çıkış", true, None);

    let _ = menu.append_items(&[
        &status_item,
        &sep1,
        &launch_discord,
        &launch_browser,
        &mode_menu,
        &rescan_item,
        &other_menu,
        &sep2,
        &exit_item,
    ]);

    let Some(icon) = make_tray_icon() else { return };
    let Ok(_tray) = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip(format!("ddpi v{VERSION}"))
        .with_icon(icon)
        .build()
    else {
        logger::log_error(
            "tray",
            "TrayIconBuilder failed; continuing without tray icon",
        );
        return;
    };

    let id_discord = launch_discord.id().clone();
    let id_browser = launch_browser.id().clone();
    let id_rec32 = m_rec32.id().clone();
    let id_sni = m_sni.id().clone();
    let id_sni_small = m_sni_small.id().clone();
    let id_rand = m_rand.id().clone();
    let id_combo = m_combo.id().clone();
    let id_rescan = rescan_item.id().clone();
    let id_log = open_log_item.id().clone();
    let id_restore = restore_item.id().clone();
    let id_update = update_item.id().clone();
    let id_lang = lang_item.id().clone();
    let id_exit = exit_item.id().clone();
    let is_tr = std::sync::atomic::AtomicBool::new(true);

    let handle_event = |id: &muda::MenuId| -> bool {
        if *id == id_lang {
            let now_tr = !is_tr.load(std::sync::atomic::Ordering::Relaxed);
            is_tr.store(now_tr, std::sync::atomic::Ordering::Relaxed);
            if now_tr {
                launch_discord.set_text("Discord'u Aç");
                launch_browser.set_text("Tarayıcıyı Aç");
                mode_menu.set_text("Mod");
                rescan_item.set_text("Yeniden Tara");
                other_menu.set_text("Ayarlar");
                open_log_item.set_text("Kayıtlar");
                restore_item.set_text("Discord'u Sıfırla");
                update_item.set_text("Güncelle");
                lang_item.set_text("Language: English");
                exit_item.set_text("Çıkış");
            } else {
                launch_discord.set_text("Open Discord");
                launch_browser.set_text("Open Browser");
                mode_menu.set_text("Mode");
                rescan_item.set_text("Re-scan");
                other_menu.set_text("Settings");
                open_log_item.set_text("Logs");
                restore_item.set_text("Reset Discord");
                update_item.set_text("Check Updates");
                lang_item.set_text("Dil: Türkçe");
                exit_item.set_text("Quit");
            }
        } else if *id == id_discord {
            discord::launch_discord_clean(false, http_port);
        } else if *id == id_browser {
            discord::launch_browser_isolated(http_port);
        } else if *id == id_rec32 {
            state.set_mode(SplitMode::RecordSplit(32));
        } else if *id == id_sni {
            state.set_mode(SplitMode::SniSplit);
        } else if *id == id_sni_small {
            state.set_mode(SplitMode::SniSmallChunks);
        } else if *id == id_rand {
            state.set_mode(SplitMode::RandomSplit);
        } else if *id == id_combo {
            state.set_mode(SplitMode::TlsAndTcpCombo);
        } else if *id == id_rescan {
            let s = state.clone();
            std::thread::spawn(move || {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    let best = rt.block_on(auto::discover_best_mode(&s.resolver));
                    s.set_mode(best);
                }
            });
        } else if *id == id_log {
            if let Some(p) = logger::log_path() {
                #[cfg(target_os = "windows")]
                let _ = crate::process::gui_command("notepad.exe", "open_log")
                    .arg(p)
                    .spawn();
                #[cfg(target_os = "macos")]
                let _ = crate::process::gui_command("open", "open_log")
                    .arg(p)
                    .spawn();
                #[cfg(target_os = "linux")]
                let _ = crate::process::gui_command("xdg-open", "open_log")
                    .arg(p)
                    .spawn();
            }
        } else if *id == id_restore {
            discord::restore_discord_settings();
        } else if *id == id_update {
            std::thread::spawn(|| match updater::run_self_update(VERSION) {
                Ok(msg) => logger::log_info("updater", &msg),
                Err(e) => logger::log_error("updater", &format!("update failed: {e}")),
            });
        } else if *id == id_exit {
            state.trigger_shutdown();
            return true;
        }
        false
    };

    #[cfg(target_os = "windows")]
    {
        #[repr(C)]
        struct Msg {
            hwnd: isize,
            message: u32,
            wparam: usize,
            lparam: isize,
            time: u32,
            pt_x: i32,
            pt_y: i32,
        }
        extern "system" {
            fn PeekMessageW(lp_msg: *mut Msg, hwnd: isize, min: u32, max: u32, remove: u32) -> i32;
            fn TranslateMessage(lp_msg: *const Msg) -> i32;
            fn DispatchMessageW(lp_msg: *const Msg) -> isize;
        }
        let mut msg = Msg {
            hwnd: 0,
            message: 0,
            wparam: 0,
            lparam: 0,
            time: 0,
            pt_x: 0,
            pt_y: 0,
        };
        loop {
            unsafe {
                while PeekMessageW(&mut msg, 0, 0, 0, 1) != 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            if state.is_shutting_down() {
                break;
            }
            if let Ok(event) = MenuEvent::receiver().try_recv() {
                if handle_event(&event.id) {
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    #[cfg(target_os = "linux")]
    {
        loop {
            if state.is_shutting_down() {
                break;
            }
            while gtk::events_pending() {
                gtk::main_iteration_do(false);
            }
            if let Ok(event) = MenuEvent::receiver().try_recv() {
                if handle_event(&event.id) {
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    #[cfg(target_os = "macos")]
    {
        extern "C" {
            static kCFRunLoopDefaultMode: *const std::ffi::c_void;
            fn CFRunLoopRunInMode(
                mode: *const std::ffi::c_void,
                seconds: f64,
                return_after_source_handled: u8,
            ) -> i32;
        }
        loop {
            if state.is_shutting_down() {
                break;
            }
            unsafe {
                CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.02, 0);
            }
            if let Ok(event) = MenuEvent::receiver().try_recv() {
                if handle_event(&event.id) {
                    break;
                }
            }
        }
    }
}
