# ddpi

[English](README.md) | [Türkçe](README.tr.md)

[![Release](https://img.shields.io/github/v/release/dante1465/discord-bypass?style=flat-square)](../../releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=flat-square)](#kullanım)

SNI tabanlı DPI filtrelemesi uygulayan ağlarda masaüstü Discord istemcisinin bağlanmasını sağlayan, Rust ile yazılmış hafif yerel HTTP CONNECT proxy'si.

## Nedir, ne değildir?

- **Yalnızca yerel proxy'dir:** Trafiği şifrelemez, IP adresinizi gizlemez ve bir VPN değildir.
- **Yönetici / root yetkisi gerekmez:** Çekirdek sürücüsü kurmadan ve sistem proxy ayarını değiştirmeden kullanıcı alanında çalışır.
- **Diğer uygulamalara sıfır etki:** Yalnızca Discord (`Discord`, `DiscordPTB` veya `DiscordCanary`) `--proxy-server` ile başlatılır. Oyunlar ve tarayıcılar doğrudan bağlantınızı kullanır.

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

### Komut satırı (CLI) seçenekleri

```sh
ddpi --no-launch          # Discord'u başlatmadan sadece proxy'yi çalıştırır
ddpi --port 8888          # Özel yerel port belirler (varsayılan: 8888)
ddpi --chunk-size 32      # TLS kayıt bölme boyutunu bayt olarak ayarlar (8..256, varsayılan: 32)
ddpi --status             # Çalışan örneğin sağlık ve önbellek metriklerini JSON olarak basar
ddpi --stop               # Çalışan örneği temiz bir şekilde kapatır
ddpi --update             # GitHub Releases üzerinden yeni sürümü kontrol edip günceller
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

## Lisans

[MIT](LICENSE)
