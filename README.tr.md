# ddpi

[English](README.md) | [Türkçe](README.tr.md)

[![Release](https://img.shields.io/github/v/release/dante1465/ddpi?style=flat-square)](../../releases)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=flat-square)](#kullanım)

SNI tabanlı DPI filtrelemesi uygulayan ağlarda masaüstü Discord istemcisinin bağlanmasını sağlayan, Rust ile yazılmış hafif yerel HTTP CONNECT proxy'si.

**Doğrudan İndir (Son Sürüm):** [Windows x64 (.exe)](https://github.com/dante1465/ddpi/releases/latest/download/ddpi-windows-x64.exe) | [Linux x64](https://github.com/dante1465/ddpi/releases/latest/download/ddpi-linux-x64) | [macOS arm64](https://github.com/dante1465/ddpi/releases/latest/download/ddpi-macos-arm64) | [macOS x64](https://github.com/dante1465/ddpi/releases/latest/download/ddpi-macos-x64)

## Nedir, ne değildir?

- **Yalnızca yerel proxy'dir:** Trafiği şifrelemez, IP adresinizi gizlemez ve bir VPN değildir.
- **Yönetici / root yetkisi gerekmez:** Çekirdek sürücüsü kurmadan ve sistem proxy ayarını değiştirmeden kullanıcı alanında çalışır.
- **Diğer uygulamalara sıfır etki:** Yalnızca Discord (`Discord`, `DiscordPTB` veya `DiscordCanary`) `--proxy-server` ile başlatılır (TCP/arayüz/metin). Oyunlar ve tarayıcılar doğrudan bağlantınızı kullanır. Not: `ddpi` yalnızca TCP trafiğini yönlendirir (UDP/WebRTC ses rölesi içermez).

| | ddpi | VPN | Çekirdek DPI araçları |
|---|---|---|---|
| Yönetici / root yetkisi | Hayır | Genellikle | Evet |
| Tüm sistemi yönlendirme | Hayır | Evet (split yoksa) | Evet |
| Oyun ping'ine etki | Yok | Genellikle | Olabilir |
| Çoklu platform | Windows, Linux, macOS | Evet | Çoğunlukla Windows/Linux |

## Nasıl çalışır?

1. Discord alan adlarını HTTPS üzerinden (Cloudflare `1.1.1.1` DoH, yedek olarak Google `8.8.8.8` DoH ve sistem DNS'i) bellek içi LRU önbelleği ve çoklu IP yedekliliği ile çözer.
2. Giden TLS `ClientHello` el sıkışma kayıtlarını tek bir yazma işleminde 32 baytlık TLS kayıtlarına böler (`--chunk-size` ile ayarlanabilir).
3. Discord'u `--proxy-server=http://127.0.0.1:8888 --disable-quic` ile başlatır ve güncelleyicinin takılmaması için `settings.json` dosyasına `DESKTOP_TTI_UPDATE_CHECK_DEADLINE_MS: 1` yazar.
4. Aktif bağlantı kalmadığında 5 dakika içinde kendini otomatik olarak kapatır.

## Kullanım

[Releases](../../releases) sayfasından işletim sisteminize uygun dosyayı indirin:

- **Windows:** `ddpi-windows-x64.exe` dosyasına çift tıklayın (konsol penceresi açmadan çalışır ve ilk açılışta masaüstüne `ddpi` kısayolu oluşturur).
- **Linux / macOS:**
  ```sh
  chmod +x ddpi-*
  ./ddpi-*
  ```

## Kurulum ve Kullanım Rehberi (Tutorial)

1. **Discord zaten kuruluysa:** İşletim sisteminize uygun `ddpi` dosyasını indirip çalıştırın. İlk açılışta ağınızı otomatik tarar, en hızlı modu önbelleğe alır, masaüstüne kısayol oluşturur ve Discord'u açar.
2. **Discord ilk defa kurulacaksa:** `ddpi --browser` komutuyla izole tarayıcıyı açıp `discord.com/download` üzerinden Discord'u indirip kurun, ardından `ddpi` çalıştırın.

### Sistem Tepsisi (Sağ Tık) Menüsü

Sağ alttaki `ddpi` ikonuna sağ tıkladığınızda şu seçenekler yer alır:
- **ddpi v1.4.1 — Active (:8888):** Aktif sürümü ve yerel portu gösterir.
- **Launch Discord:** Discord'u `ddpi` üzerinden başlatır.
- **Launch Browser:** Chrome/Edge/Brave tarayıcısını izole oturumla `ddpi` üzerinden açar.
- **Split Mode:** Paket bölme stratejisini değiştirir (`record-32`, `sni-split`, `sni-small`, `random-split`, `tls-tcp-combo`).
- **Re-scan Network (--auto):** Mevcut ağ için stratejileri yeniden tarar.
- **Open Log File:** Sorun giderme için `ddpi.log` dosyasını açar.
- **Restore Discord Settings:** Discord `settings.json` ayarlarını eski haline döndürür.
- **Check for Updates:** GitHub Releases üzerinden SHA-256 doğrulamalı güncelleme kontrolü yapar.
- **Exit:** Ayarları geri yükleyip `ddpi`'yi temiz şekilde kapatır.

### Komut satırı (CLI) seçenekleri

```sh
ddpi --auto               # Stratejileri discord.com üzerinde test edip en hızlısını önbelleğe alır
ddpi --mode sni-split     # Strateji: record-32 | record-16 | sni-split | tcp-frag-2 | combo
ddpi --browser            # Chrome/Edge/Brave'i izole bir oturumda ddpi üzerinden başlatır
ddpi --no-launch          # Discord'u başlatmadan HTTP (:8888) + SOCKS5 TCP (:1080) çalıştırır
ddpi --no-tray            # Sistem tepsisi ikonunu devre dışı bırakır
ddpi --host 127.0.0.1     # Dinlenecek IP (loopback dışı için --proxy-auth veya DDPI_PROXY_AUTH gerekir)
ddpi --proxy-auth u:p     # HTTP/SOCKS5 kimlik doğrulaması (veya DDPI_PROXY_AUTH=u:p)
ddpi --port 8888          # Özel HTTP CONNECT portu (varsayılan: 8888)
ddpi --socks-port 1080    # Özel SOCKS5 TCP portu (varsayılan: 1080)
ddpi --chunk-size 32      # TLS kayıt bölme boyutunu bayt olarak ayarlar (8..256, varsayılan: 32)
ddpi --status             # Çalışan örneğin sağlık ve önbellek metriklerini JSON olarak basar
ddpi --stop               # Çalışan örneği temiz bir şekilde kapatır
ddpi --restore            # Orijinal Discord settings.json anahtarlarını geri yükler
ddpi --update             # GitHub Releases'tan indirip SHA-256 doğrular (bütünlük kontrolüdür, kriptografik imza değildir)
ddpi --install-shortcut   # Masaüstü kısayolunu oluşturur
ddpi --version            # Sürümü yazdırır
```

## Kaynak koddan derleme

Gereksinim: Rust 1.75+

```sh
cargo test
cargo build --release
```

Derlenen ikili dosya `target/release/ddpi` (Windows'ta `.exe`) konumuna yazılır.

## Test Edilen Ağlar

| Sağlayıcı | Tarih | Sürüm | Engel | Metin | Ses | Kullanılan Mod |
|---|---|---|---|---|---|---|
| Vodafone TR | 2026-12-21 | v1.4 | Var | Çalışıyor | Çalışıyor (doğrudan UDP) | `record-32` |
| Superonline | — | — | — | Test edilmedi | Test edilmedi | — |
| Türk Telekom | — | — | — | Test edilmedi | Test edilmedi | — |
| TurkNet | — | — | — | Test edilmedi | Test edilmedi | — |

## Lisans

[GPL-3.0](LICENSE)
