<p align="center">
  <img src="assets/logo.png" alt="ddpi logo" width="128" />
</p>

<h1 align="center">ddpi</h1>

<p align="center">
  <strong>Türkçe</strong> | <a href="README.en.md">English</a>
</p>

<p align="center">
  DPI kısıtlamalı ağlarda Discord ve web trafiği için hafif, yerel <strong>DoH + TLS Record-Splitting</strong> proxy aracı.
</p>

---

## Özellikler (v1.7.0)

- **DNS-over-HTTPS (DoH)**: DNS zehirlenmesini ve engellemelerini aşmak için şifreli DNS çözümleme (TTL tabanlı LRU önbellek).
- **TLS Record & SNI Splitting**: `record-32`, `record-16`, `sni-split`, `sni-small`, `random-split`, `tls-tcp-combo` ve `tcp-frag` stratejileri.
- **Auto Scan (`--auto`)**: Ağdaki en hızlı ve kararlı bypass yöntemini paralel probe'larla otomatik seçer; timeout durumunda askıda kalan görevleri temizce iptal eder.
- **Domain Learning**: Her domain için en uygun stratejiyi öğrenir, ağ bazlı izole profillerde saklar ve sonraki gerçek bağlantılarda otomatik uygular.
- **Ağ Değişimi Algılama (Network Change Detection)**: Wi-Fi/Ethernet/VPN geçişlerinde eski ağ profillerini geçersiz kılar, yeni ağın profilini yükler ve gerekirse yeniden tarama başlatır.
- **HTTP `CONNECT` + SOCKS5 (TCP & UDP ASSOCIATE)**: Varsayılan olarak `127.0.0.1:8888` (HTTP) ve `127.0.0.1:8889` (SOCKS5) üzerinde çalışır.
- **Türkçe Sistem Tepsisi Menüsü**: Tek tıkla Discord veya izole tarayıcı başlatma, mod seçimi, ağ yeniden tarama, günlük dosyası ve güncelleme kontrolü.
- **Hızlı Açılış**: Proxy dinleyicisi bloklanmadan anında ayağa kalkar; Discord/tarayıcı başlatma ve DoH ön-ısıtma arka planda paralel yürütülür.

---

## Kurulum ve Kullanım

### Hazır İkili (Windows & Linux)

[Releases](https://github.com/dante1465/ddpi/releases) sayfasından işletim sisteminize uygun ikiliyi indirin:

- **Windows (x64)**: `ddpi-windows-x64.exe`
- **Linux (x64)**: `ddpi-linux-x64`

Çift tıklayarak veya terminalden çalıştırabilirsiniz:

```bash
ddpi.exe
```

### Komut Satırı Seçenekleri

| Seçenek | Açıklama |
|---|---|
| `--port <PORT>` | HTTP proxy portu (varsayılan: `8888`) |
| `--socks-port <PORT>` | SOCKS5 proxy portu (varsayılan: `8889`) |
| `--host <HOST>` | Dinlenecek adres (varsayılan: `127.0.0.1`) |
| `--mode <MOD>` | Bypass modu (`record-32`, `sni-split`, `sni-small`, `random-split`, `tls-tcp-combo`, `none`) |
| `--auto` | Başlangıçta otomatik ağ taraması çalıştırır |
| `--no-launch` | Discord'u otomatik başlatmaz |
| `--browser` | Discord yerine izole tarayıcı oturumu açar |
| `--no-tray` | Sistem tepsisi ikonunu devre dışı bırakır |
| `--report` | `ddpi-report.txt` tanılama raporu üretir |
| `--version` | Sürüm bilgisini gösterir |

---

## Kaynak Koddan Derleme ve Test

Gereksinim: **Rust 1.82+** (MSRV `1.82`).

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

Linux üzerinde sistem tepsisi derlemesi için:

```bash
sudo apt-get install -y libgtk-3-dev libayatana-appindicator3-dev libxdo-dev
```

---

## Lisans

[GPL-3.0-only](LICENSE)
