# discord-bypass

[English](README.md) | [Türkçe](README.tr.md)

SNI tabanlı DPI filtrelemesi uygulayan ağlarda masaüstü Discord istemcisinin VPN veya sistem geneli proxy değişikliği olmadan bağlanmasını sağlayan, Rust ile yazılmış hafif yerel HTTP CONNECT proxy'si.

## Nasıl çalışır?

1. Discord alan adlarını HTTPS üzerinden (Cloudflare `1.1.1.1` DoH, yedek olarak Google `8.8.8.8` DoH ve sistem DNS'i) bellek içi LRU önbelleği ve çoklu IP yedekliliği ile çözer.
2. Giden TLS `ClientHello` el sıkışma kayıtlarını tek bir yazma işleminde 32 baytlık TLS kayıtlarına böler.
3. Kurulu Discord istemcisini (`Discord`, `DiscordPTB` veya `DiscordCanary`) `--proxy-server=http://127.0.0.1:8888 --disable-quic` parametreleriyle başlatır ve güncelleyicinin takılmaması için `settings.json` dosyasına `DESKTOP_TTI_UPDATE_CHECK_DEADLINE_MS: 1` yazar.
4. Aktif bağlantı kalmadığında 5 dakika içinde kendini otomatik olarak kapatır.

Hiçbir sistem proxy ayarına, ağ bağdaştırıcısına veya çekirdek sürücüsüne dokunulmaz. Diğer uygulamalar ve oyunlar etkilenmez.

## Kullanım

[Releases](../../releases) sayfasından işletim sisteminize uygun dosyayı indirip çalıştırın:

- **Windows:** `discord-bypass-windows-x64.exe` dosyasına çift tıklayın (konsol penceresi açılmadan çalışır).
- **Linux / macOS:**
  ```sh
  chmod +x discord-bypass-*
  ./discord-bypass-*
  ```

### Komut satırı (CLI) seçenekleri

```sh
discord-bypass --no-launch   # Discord'u başlatmadan sadece proxy'yi çalıştırır
discord-bypass --status      # Çalışan örneğin sağlık ve önbellek metriklerini JSON olarak basar
discord-bypass --stop        # Çalışan örneği temiz bir şekilde kapatır
```

## Kaynak koddan derleme

Gereksinim: Rust 1.75+

```sh
cargo test
cargo build --release
```

Derlenen ikili dosya `target/release/discord-bypass` (Windows'ta `.exe`) konumuna yazılır.

## Lisans

[MIT](LICENSE)
