# Moto E22 (`borag`) — Air-Gapped USB HID Keychain

A factory-reset-persistent, de-Googled, **hard air-gapped** Android 12 system with a **source-built `4.19.191` kernel**, native **USB HID Boot Keyboard** credential injector, **TI `BQ25601` hardware battery-bypass guard**, and **bidirectional kernel Netfilter firewall** for the **Motorola Moto E22** (`borag` / `XT2239-9`, MediaTek `MT6765H`, firmware `SOVS32.121-56-47`).

Turns an out-of-support smartphone into a dedicated **offline USB HID password & 2FA hardware token** paired with **KeePassDX + Magikeyboard** (zero Android clipboard exposure) and **Binary Eye** (`ACTION_SEND`), while keeping **`dm-verity` `enforcing`**, **`SELinux` `Enforcing`**, RSA-4096 AVB verification, and stock `vendor_a` audio/camera compatibility.

---

## Project Status & Milestones Achieved

All core architectural goals — including the **source-built Air-Gap kernel** and **rootless (`no-root`) build pipeline** originally planned during early prototyping — are complete and verified on hardware:

- **Source-Built Air-Gap Kernel (`4.19.191`, `MMI-SOVS32.121-56-47`):** Following Motorola's official kernel source release in **[`MotorolaMobilityLLC/kernel-mtk#321`](https://github.com/MotorolaMobilityLLC/kernel-mtk/issues/321)**, the kernel is now compiled reproducibly from source ([`scripts/build_kernel_borag.sh`](scripts/build_kernel_borag.sh)) using [`kernel/configs/borag_airgap.fragment`](kernel/configs/borag_airgap.fragment). Wireless stacks (`WIRELESS`, `CFG80211`, `MAC80211`, `WLAN`, `BT`, `MTK_COMBO`, `MTK_GPS_SUPPORT`, `MTK_FMRADIO`, `MTK_BTIF`, `SND_SOC_MTK_BTCVSD`) are **disabled at compile time** (`-640 KB` `Image.gz`), while preserving `USB_CONFIGFS_F_HID=y`, wired USB-C Ethernet (`USB_RTL8152=y`, `USB_NET_AX8817X=y`), built-in 3.5 mm audio jack (`SND_SOC_MT6357_ACCDET=y`), and Netfilter (`NETFILTER_XT_MATCH_OWNER=y`, `NF_CONNTRACK=y`).
- **Rootless (`no-root`) Architecture Complete + Optional Rooted Dev Variant:**
  - The rootless production pipeline is built and verified: [`scripts/patch_system_sepolicy_noroot.py`](scripts/patch_system_sepolicy_noroot.py) compiles cleanly under the device's own `/system/bin/secilc` (custom `borag_ctl`, `borag_keychain_app`, `borag_hidg_device`, `borag_data_file`, `borag_hid_req_prop` SELinux domains), `AFWall+` has been replaced by zero-APK [`borag-firewall`](device-scripts/borag-firewall), battery protection runs natively in kernel (`mtk_charger.c`, zero ACC/Magisk daemon), and `boot_a-airgap-noroot.img` passes full 8-partition AVB verification.
  - An optional **rooted convenience variant** (`boot_a-airgap-rooted.img` with Magisk v31.1, plus an immutable `v2.0` rooted-with-radios fallback documented in [`docs/BORAG-FALLBACK-RECOVERY.md`](docs/BORAG-FALLBACK-RECOVERY.md)) is retained alongside the rootless build for fast ADB/fastboot iteration and future radio/kernel experiments.

---

## Key Components

### 1. Source-Built Kernel & Versioned C Patches ([`kernel/`](kernel/))
- **[`0001-f_hid-honor-configfs-report-desc.patch`](kernel/patches/0001-f_hid-honor-configfs-report-desc.patch):** Clean C fix for MediaTek's missing `else` branch in `drivers/usb/gadget/function/f_hid.c:hidg_alloc()`, honoring userspace 63-byte Boot Keyboard descriptors (`bInterfaceClass=3`, `bInterfaceSubClass=1`, `bInterfaceProtocol=1`, `wMaxPacketSize=8`) while preserving KPOC charger fallback when `report_desc == NULL`. *(The legacy 4-byte binary patch [`scripts/patch_boot_hid.py`](scripts/patch_boot_hid.py) remains available for stock-kernel fallback builds.)*
- **[`0002-tcpc-wusb3801-prefer-try-snk.patch`](kernel/patches/0002-tcpc-wusb3801-prefer-try-snk.patch):** Initializes the `WUSB3801` Type-C controller in pure hardware **`WUSB3801_SNK` (`0x80`, `Rd`)** mode and exposes instant non-blocking `/sys/bus/i2c/devices/6-0068/borag_cc_mode` (`snk` / `drp`, 25 ms `SM_RST` pulse). Guarantees plug-and-play USB-C-to-USB-C keyboard enumeration against DRP hosts and Android phones (e.g. Pixel) without triggering MTP/Files or blocking on non-existent USB-PD swaps.
- **[`0003-mtk-charger-borag-charge-limit.patch`](kernel/patches/0003-mtk-charger-borag-charge-limit.patch):** Native Android 15/16 & `vendor.lineage.health`-grade battery health guard directly inside `drivers/power/supply/mtk_charger.c` and `mtk_basic_charger.c` (**0 % extra CPU, 0 background daemons**). Drives the **TI `BQ25601`** charger IC into true **hardware Bypass / Battery Idle** (`CHG_CONFIG=0`, `power_path=1`, `IBAT ≈ 0 mA`) at configurable stop/resume hysteresis (default **80 % / 75 %**), thermal cutoff (**42 °C**), optional hardware `VREG` voltage cap (`4.00–4.40 V`), instant **Bypass Now**, and auto-resetting **1-time 100 % calibration**.

### 2. Three Native Zero-`INTERNET` Material You Apps
All custom apps follow Android 12 **Material You Dynamic Color** (`@android:color/system_*`, Day/Night), include full-bleed `<adaptive-icon>` vectors, support **English & Spanish** following system locale, declare **zero `INTERNET` permission** (asserted at build time via `aapt2`), and compile cleanly with JDK 17 + Android SDK 32 + Build-Tools 34:

- **`BoragKeychain` v2.4.0** ([`keychain-app/`](keychain-app/), ~74 KB, `FLAG_SECURE`):
  - **Tab 1 — HID Keyboard:** protected input field for **KeePassDX Magikeyboard** (`InputConnection`, zero clipboard) and **Binary Eye** (`ACTION_SEND`), **Auto-send** with immediate RAM wipe, **`+ Enter`**, quick keys (`Tab`, `Enter`, `Esc`, `⌫`, `Clear`), **ES-LATAM / ES-ES / US** scan-code tables with full dead-key compositions (acute, diaeresis, circumflex, grave), selectable **Extended Unicode / High-ANSI fallback** (**Linux** ISO 14755 `Ctrl+Shift+U`, **Windows** `Alt+Numpad 0xxx` Win-1252, **Off (BIOS)**) with skipped-character warning, and `5–120 ms` delay slider.
  - **Tab 2 — USB & Firewall:** 1-tap control for `/product/bin/borag-hid` (`HID Only`, `ADB + HID`, `Normal USB`, `USB-C UFP`, race-proof ConfigFS `ln -sn`) and `/product/bin/borag-firewall` (`Block All`, `Audit Apps`), with 8 s shell timeouts and anti-queue tap guards.
- **`BoragBattery` v1.0** ([`battery-app/`](battery-app/), 52 KB):
  - Native Material You controller for `/sys/devices/platform/charger/borag_charge_ctl` via [`borag-charge`](device-scripts/borag-charge).
  - Live telemetry via native `ACTION_BATTERY_CHANGED` (`%`, `mV`, `mA`, `°C`, `W`, `<20 %` longevity badge), stop/resume/thermal sliders, `BQ25601 VREG` voltage cap pills, **`Bypass Now`**, and **`Charge 100% Once`**.
- **`BoragWallpapers` v2.2** ([`scripts/build_wallpapers_apk.py`](scripts/build_wallpapers_apk.py)):
  - Offline *Art by Google Pixel* / *Arte de Google Pixel* gallery (70 curated artworks; `AOSP12-WP.png` kept standalone as the native system default wallpaper via RRO).
  - **0 ms boot cost:** pre-rotates the next wallpaper on clean shutdown/reboot via `init` `on property:sys.shutdown.requested=*`, so Monet Dynamic Color is ready from millisecond 0 on boot.

### 3. Bidirectional Kernel Firewall & Offline 2FA RTC Sync
- **`/product/bin/borag-firewall`** ([`device-scripts/borag-firewall`](device-scripts/borag-firewall)): Replaces `AFWall+` with zero APK and zero daemon:
  - **`BORAG_OUT` (IPv4 + IPv6):** default-**`DROP`** outbound outside `lo`, with persistent per-app `xt_owner` exceptions in `/data/misc/borag/firewall.allow` (`allow <pkg>` / `deny <pkg>` / `reset` / `list` in `0.21 s`).
  - **`BORAG_IN` (IPv4 + IPv6):** stateful default-**`DROP`** unsolicited inbound (`lo` + `-m conntrack --ctstate RELATED,ESTABLISHED` permitted, plus optional explicit ports via `allow-in <tcp|udp> <port>`).
- **`scripts/sync-borag-clock.sh`** ([`scripts/sync-borag-clock.sh`](scripts/sync-borag-clock.sh)): Syncs exact UTC time, IANA timezone, and physical hardware RTC (`/dev/rtc0` via `hwclock -w`) over ADB so offline **TOTP 2FA** codes in KeePassDX stay accurate across reboots without NTP/NITZ.

### 4. Factory-Reset-Persistent Minimal Android 12 Base
- Physically de-Googled & de-Moto'd `product_a` + `system_a` (`super.img` reduced by ~1.7 GiB), signed with private RSA-4096 AVB keys (`dm-verity` **`enforcing`**, `SELinux` **`Enforcing`**), native AOSP Files (`DocumentsUIGoogle`) exposed in App Drawer.
- Preinstalled FOSS apps (see [`apks/SHA256SUMS.txt`](apks/SHA256SUMS.txt)): **KeePassDX Libre** (zero `INTERNET`), **BoragKeychain**, **BoragBattery**, **BoragWallpapers**, **AOSP LatinIME** (`Follow System` + Material Dark), **Binary Eye**, **Termux**, **Auxio**, and **Fossify Notes** (OOB dark launcher icon).

---

## Repository Structure

```text
moto-e22-borag-hid-keychain/
├── battery-app/         # BoragBattery (com.borag.battery) Material You native app (zero INTERNET)
├── keychain-app/        # BoragKeychain (com.borag.keychain) USB HID injector (zero INTERNET)
├── kernel/
│   ├── configs/         # borag_airgap.fragment (compile-time wireless/Connsys removal)
│   └── patches/         # 0001 f_hid, 0002 WUSB3801 pure-SNK, 0003 BQ25601 charge guard
├── device-scripts/      # borag-hid, borag-firewall, borag-charge, borag-radios, borag-oob-setup.sh, .rc
├── scripts/             # Kernel build/repack, APK/overlay builders, AVB super packer, no-root SELinux, RTC sync
├── docs/                # Architecture, minimal OOB, HID/Off-Grid notes, and fallback recovery guide
├── assets/              # 63-byte USB HID Boot Keyboard report descriptor
└── apks/                # Checksums (SHA256SUMS.txt) for preinstalled FOSS APKs
```

---

## Documentation
- [`docs/BORAG-USB-HID-KEYCHAIN.md`](docs/BORAG-USB-HID-KEYCHAIN.md) — `f_hid` fix, WUSB3801 pure-SNK, `borag-hid` controller, and `BoragKeychain` architecture.
- [`docs/BORAG-OFFGRID-KEYCHAIN.md`](docs/BORAG-OFFGRID-KEYCHAIN.md) — Air-Gap kernel, bidirectional `borag-firewall`, `borag-charge` + `BoragBattery`, and fast `fastbootd` flashing workflow.
- [`docs/BORAG-MINIMAL-OOB.md`](docs/BORAG-MINIMAL-OOB.md) — debloat inventory, static RRO overlays, AVB verification, and stock recovery.
- [`docs/BORAG-FALLBACK-RECOVERY.md`](docs/BORAG-FALLBACK-RECOVERY.md) — restoring the immutable rooted-with-radios fallback snapshot (`v2.0`).

## Upstream Kernel Source
- Motorola Moto E22 (`XT2239-9`, `SOVS32.121-56-47`) kernel source release: **[`MotorolaMobilityLLC/kernel-mtk#321`](https://github.com/MotorolaMobilityLLC/kernel-mtk/issues/321)** (tag `MMI-SOVS32.121-56-47`).
