# CardPanda

**PCR532 / ChameleonMini RevGP 雙頻讀卡機工具箱** — Windows（PySide6）＋ Android（Kotlin，USB OTG）。

[English](#english) | [中文](#中文)

---

## English

CardPanda is a toolbox for the **PCR532** dual-frequency card reader/writer (aka **ChameleonMini RevGP** / PCR Panda V2.0, USB ID `2341:0043`), covering both **125 kHz LF** (ID cards: EM4100/TK4100…) and **13.56 MHz HF** (MIFARE Classic…). Two independent implementations share the same protocol stack:

- **Windows** — PySide6 desktop app (serial via pyserial, engines via bundled mfoc/mfcuk CLI)
- **Android** — native Kotlin app (USB Host, `usb-serial-for-android`), verified on real hardware

### Features

| Area | What it does |
|---|---|
| HF read/write | MIFARE Classic 1K/4K full dump read/write, block edit, key A/B, manufacturer block, BCC check |
| UID clone | CUID/UID/FUID card write, block-0 BCC, locked-UID handling |
| LF (125 kHz) | ID card read via REVG `D4/D5` custom protocol → frequency code + card number |
| REVG console | Full ASCII protocol layer: `PCRPANDA?`, `CONFIG=`, `SETTING=`, `IDENTIFY`, `STORE`, `PCRCLEAR`, `UID=`, `OFFLINEREAD`, free-form command |
| XModem transfer | Dump upload/download (`PCRUPLOAD`/`DOWNLOAD`), key upload/download (`KEYUPLOAD`/`KEYDOWNLOAD`), XModem-128 faithful port of the official implementation |
| Detection log | `downloadDet` packet parse + mfkey32v2 key-recovery candidates from nested nonces |
| Vendor CLI | 17 buttons wiring the official APK console's mfoc flags (`-e/-r/-H/-R/-X/-I/-m/-W/-F/-s/-g/-Z/-U/-q/-w/-Q/-j`) |
| EasyCard | 悠遊卡 community keys, balance-area decode, Darkside/Nested/automatic attack chain |
| Extras | Foomiibo (amiibo generator), GDM rolling-code mode, sniff/detection slots |

### Hardware

- PCR532「ID/IC雙頻機」(ChameleonMini RevGP), USB composite device — appears as *Arduino UNO* CDC serial + mass storage
- Windows: COM port @ 115200 8N1. Android: USB OTG, auto-detect + permission request on plug-in

### Install

**Windows**

```bat
cd windows
pip install pyserial PySide6 numpy
run.bat
```

**Android** — install `apk/pcr532-android.apk` (minSdk 24, arm64/armv7 universal debug build), plug the reader via OTG, pick the device, press 連接.

### Build from source (Android)

```bat
cd android
gradle assembleDebug   :: Gradle 9.x, JDK 17, AGP 9.1 — no wrapper included
```

### Project layout

```
windows/   PySide6 app (main.py, pn532.py, revg.py, mifare.py, crypto1.py, engines/…)
android/   Kotlin app (MainActivity, 4 fragments, Rev/XModem/Pn532/DetectionData)
docs/      官方APK功能清單.md (vendor APK feature audit) · 卡片記錄.md (card test log)
apk/       prebuilt pcr532-android.apk
```

### Acknowledgements

- **PCR532 / official APK** (`cn.rrg.rdv`, rfidfans vendor build) — protocol reference, decompiled for wire-format truth
- **[OpenRevGP](https://github.com/AuroraRAS/OpenRevGP)** (GPL-3.0) — open-source host for the same hardware; detection packet format cross-check
- **[mfoc / mfcuk / libnfc](https://github.com/nfc-tools)** — engine binaries under `windows/engines/`
- **[usb-serial-for-android](https://github.com/mik3y/usb-serial-for-android)** (Apache-2.0)

### Disclaimer

For cards and readers **you own or are authorized to test**. Educational/research tooling.

---

## 中文

CardPanda 是 **PCR532** 雙頻讀卡機（＝**ChameleonMini RevGP**／PCR Panda V2.0，USB ID `2341:0043`）的工具箱，涵蓋 **125 kHz 低頻**（ID 卡：EM4100/TK4100…）與 **13.56 MHz 高頻**（MIFARE Classic…）兩條天線。兩套獨立實作共用同一組協議棧：

- **Windows** — PySide6 桌面版（pyserial 序列埠＋內嵌 mfoc/mfcuk CLI 引擎）
- **Android** — 原生 Kotlin（USB Host、`usb-serial-for-android`），實機驗證通過

### 功能

| 區塊 | 內容 |
|---|---|
| HF 讀寫 | MIFARE Classic 1K/4K 整包讀寫、區塊編輯、Key A/B、出廠塊、BCC 檢查 |
| UID 複製 | CUID/UID/FUID 卡寫入、block0 BCC、鎖 UID 處理 |
| LF 低頻 | ID 卡讀取（REVG `D4/D5` 自訂協議）→ 頻率碼＋卡號 |
| REVG 主控台 | 完整 ASCII 協議層：`PCRPANDA?`、`CONFIG=`、`SETTING=`、`IDENTIFY`、`STORE`、`PCRCLEAR`、`UID=`、`OFFLINEREAD`、自由指令 |
| XModem 傳輸 | Dump 上傳／下載（`PCRUPLOAD`/`DOWNLOAD`）、金鑰上傳／下載（`KEYUPLOAD`/`KEYDOWNLOAD`）、XModem-128 忠實移植官方實作 |
| 偵測記錄 | `downloadDet` 封包解析＋mfkey32v2 金鑰還原候選（nested nonce） |
| 官方指令 | 17 顆按鈕直連官方 APK 主控台的 mfoc 旗標（`-e/-r/-H/-R/-X/-I/-m/-W/-F/-s/-g/-Z/-U/-q/-w/-Q/-j`） |
| 悠遊卡 | 社群金鑰、餘額區解讀、Darkside/Nested/自動攻擊鏈 |
| 其他 | Foomiibo（amiibo 產生器）、GDM 滾動碼模式、偵測 slot |

### 硬體

- PCR532「ID/IC雙頻機」，USB 複合裝置 — 系統上看起來是 *Arduino UNO* CDC 序列埠＋磁碟
- Windows：COM 埠 @ 115200 8N1。Android：USB OTG，插入自動偵測＋權限請求

### 安裝

**Windows**

```bat
cd windows
pip install pyserial PySide6 numpy
run.bat
```

**Android** — 安裝 `apk/pcr532-android.apk`（minSdk 24），OTG 接上讀卡機，spinner 選裝置→按「連接」。

### Android 原始碼建置

```bat
cd android
gradle assembleDebug   :: Gradle 9.x、JDK 17、AGP 9.1（內無 wrapper）
```

### 目錄結構

```
windows/   PySide6 版（main.py、pn532.py、revg.py、mifare.py、crypto1.py、engines/…）
android/   Kotlin 版（MainActivity、4 個 fragment、Rev/XModem/Pn532/DetectionData）
docs/      官方APK功能清單.md（官方 APK 功能盤點）· 卡片記錄.md（卡片實測記錄）
apk/      pcr532-android.apk 預編譯
```

### 致謝

- **PCR532／官方 APK**（`cn.rrg.rdv`，rfidfans vendor build）— 協議參考，反編譯核對線格式
- **[OpenRevGP](https://github.com/AuroraRAS/OpenRevGP)**（GPL-3.0）— 同硬體開源 host；偵測封包格式交叉驗證
- **[mfoc / mfcuk / libnfc](https://github.com/nfc-tools)** — `windows/engines/` 引擎二進位
- **[usb-serial-for-android](https://github.com/mik3y/usb-serial-for-android)**（Apache-2.0）

### 免責聲明

僅供測試**自己擁有或已授權**的卡片與讀卡機。教學／研究用途。

---

## License

[MIT](LICENSE) © 2026 Mark Tsai