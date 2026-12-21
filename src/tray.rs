use std::sync::Arc;

use muda::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIconBuilder};

use crate::{discord, updater, ProxyState, VERSION};

fn make_tray_icon() -> Option<Icon> {
    // 16x16 indigo-blue rounded square icon (RGBA)
    let size = 16u32;
    let mut rgba = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let edge = (x == 0 || x == size - 1) && (y == 0 || y == size - 1);
            if edge {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            } else if (4..12).contains(&x) && (4..12).contains(&y) {
                rgba.extend_from_slice(&[255, 255, 255, 255]);
            } else {
                rgba.extend_from_slice(&[88, 101, 242, 255]);
            }
        }
    }
    Icon::from_rgba(rgba, size, size).ok()
}

pub fn spawn_tray(state: Arc<ProxyState>, http_port: u16) {
    std::thread::spawn(move || {
        let menu = Menu::new();
        let status_item = MenuItem::new(format!("ddpi v{VERSION} — Active (:{http_port})"), false, None);
        let sep1 = PredefinedMenuItem::separator();
        let launch_discord = MenuItem::new("Launch Discord", true, None);
        let launch_browser = MenuItem::new("Launch Browser", true, None);
        let update_item = MenuItem::new("Check for Updates", true, None);
        let sep2 = PredefinedMenuItem::separator();
        let exit_item = MenuItem::new("Exit", true, None);

        let _ = menu.append_items(&[
            &status_item,
            &sep1,
            &launch_discord,
            &launch_browser,
            &update_item,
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
            return;
        };

        let id_discord = launch_discord.id().clone();
        let id_browser = launch_browser.id().clone();
        let id_update = update_item.id().clone();
        let id_exit = exit_item.id().clone();

        #[cfg(target_os = "windows")]
        {
            // Pump Win32 messages on this thread so the tray icon & menu stay responsive
            loop {
                if let Ok(event) = MenuEvent::receiver().try_recv() {
                    if event.id == id_discord {
                        discord::launch_discord_clean(false, http_port);
                    } else if event.id == id_browser {
                        discord::launch_browser_isolated(http_port);
                    } else if event.id == id_update {
                        let _ = updater::run_self_update(VERSION);
                    } else if event.id == id_exit {
                        state.trigger_shutdown();
                        break;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }

        #[cfg(not(target_os = "windows"))]
        {
            while let Ok(event) = MenuEvent::receiver().recv() {
                if event.id == id_discord {
                    discord::launch_discord_clean(false, http_port);
                } else if event.id == id_browser {
                    discord::launch_browser_isolated(http_port);
                } else if event.id == id_update {
                    let _ = updater::run_self_update(VERSION);
                } else if event.id == id_exit {
                    state.trigger_shutdown();
                    break;
                }
            }
        }
    });
}
