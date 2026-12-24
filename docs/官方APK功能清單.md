# 官方 APK 功能清單（REA 反組譯）

> 來源：`pcr532.apk` — `com.pcr532.leon` v1.6.6.6（code 26），minSdk 21 / target 30，5464 classes，82 activities。
> 工具鏈：REA 7.2.0（Node 24）+ jadx-headless-mcp 0.8.0 + apktool 3.0.3。
> 範圍決定：**雲端／後門部分排除**（VIP/SVIP、雲卡平台、金幣商城、上傳下載、註冊登入）。
> 日期：2026-12-24。

## 技術底層（從 class inventory 確認）

| 層 | 實作 | 備註 |
|---|---|---|
| USB 序列埠 | `com.felhr.usbserial.*`（CDC/CH34x/CP2102/FTDI/PL2303/BLED112） | 跟我們 APK 用的 mik3y 同family，`CDCSerialDevice` 覆蓋 PCR532 |
| USB 控制層 | `cn.proxgrind.com.UsbSerialControl`（connect/getInput/getOutput 純串流） | 無框protocol，只在 transport |
| 藍牙 SPP | `cn.proxgrind.com.AbsBluetoothSpp` / `SppHasBlock` / `SppNonBlock` + `PN532SppUartModel` | 官方支援藍牙讀卡器 |
| 串流介面 | `com.iobridges.com.Communication`（只有 InputStream/OutputStream） | 傳輸 abstraction |
| M1 卡操作 | `cn.dxl.mifare.*`（MifareAdapter、StdMifareImpl、Nested/HardNested/PRNG Adapter、MifareClassicUtils、NfcTagListenUtils） | DXL 開源（RRG 血統，`tips_power` 明示感謝 RRG + DXL） |
| 主 UI | `cn.rrg.rdv.activities.*`：main / connect / px53x / tools / standard / admin / chameleon | 82 activities |

## 功能地圖（在scope）

### A. 連接
| # | 功能 | 類別／字串 | 移植標的 |
|---|---|---|---|
| A1 | PCR532 USB 序列連接（含 USB_DEVICE_ATTACHED 自動跳連接頁） | `PN532UartConnectActivity` + `PN532Usb2UartModel` + `@xml/device_filter` | Windows＋APK |
| A2 | 藍牙 SPP 連接 | `PN532SppUartModel` + `AbsBluetoothSpp` | APK（Windows 也可） |
| A3 | 直接連接（跳過列舉） | `bslconnect`「直接連接」 | 兩邊 |
| A4 | 連接狀態：重連／下拉刷新 | `dc_reconnect` / `dc_refresh` | 兩邊 |

（A5 `Acr122uHkUsbConnectActivity` raw-bulk、A6 Chameleon GP/E USB — 外掛讀卡器，選配，先不做）

### B. M1 讀寫
| # | 功能 | 類別／字串 | 移植 |
|---|---|---|---|
| B1 | 讀卡（全 dump） | `PN53XTagReadModel`、`readtag`「Read」 | 已有 → 補齊 |
| B2 | 寫卡（dump→卡） | `PN53XTagWriteModel`（`getTag(): MifareAdapter`）、`writetag`「Write」 | 已有 → 補齊 |
| B3 | 讀單扇區 | `read_a_sector`「Read One Sector」、`sector` | 兩邊新增 |
| B4 | 寫單塊 | `write_a_block`「Write One Block」、`title_write_block_hint`「write block from input」 | 兩邊新增 |
| B5 | 從 0 依序寫入 | `title_use_order_write` | 兩邊 |
| B6 | 延遲寫入 | `cs_delay_write`「延時寫入」 | 兩邊 |
| B7 | 允許寫卡號（UID block 解鎖） | `cs_writeuid`「允許寫卡號」 | 兩邊 |
| B8 | 寫入驗證提示 | `msg_wite_finish`（寫完建議讀卡驗證） | 流程 |

### C. 雙頻 / ID（125 kHz）
| # | 功能 | 類別／字串 | 移植 |
|---|---|---|---|
| C1 | 讀 ID 卡 | `cs_readid`「讀ID卡」、`cs_idmode`「ID卡模式」 | 已有（D4/D5 幀）→ 補 UI |
| C2 | 寫 ID 卡 | `cs_writeid`「寫ID卡」、`writeidcard`「Write id card sucessfull」 | **兩邊新增** |
| C3 | ID 號寫卡（十進制卡號） | `cs_writeidnum`、`tenmode`「卡號10進制模式」 | **兩邊新增** |
| C4 | 讀 IC 卡號（UID 複製流程入口） | `title_clone_uid`「讀IC卡號」 | 兩邊 |
| C5 | UID / SAK 模式顯示 | `title_uidmode`、`title_sakmode` | 已有 |
| C6 | IC→ID 四步clone流程 | `cs_first_step`～`cs_fourth_step`（選已解密檔→寫空白介質A→手機錢包模擬A→寫資料到手機/手環） | 流程檔案 |

### D. 解卡（金鑰破解）
| # | 功能 | 類別／字串 | 移植 |
|---|---|---|---|
| D1 | 一鍵解卡 | `cs_decode_ic`「一鍵解卡」、`apd_onekeywrite_`「一鍵讀寫」 | 兩邊 |
| D2 | 極速解卡 | `cs_speed_`「極速解卡」 | 兩邊 |
| D3 | Decrypt One / All / History | `title_decrypt_one/all/history` | 兩邊 |
| D4 | MFCUK 爆破全加密 | `MfcukConsoleActivity`、`mfcuk_alllock`「爆破全加密」 | 兩邊（Windows 用 mfcuk.exe；APK 純實作） |
| D5 | MFCUK→半加密自動／手動跳轉 | `mfcuk_autojump` / `mfcuk_handjump` / `mfcuk_over` / `mfcuk_detect` | 流程 |
| D6 | MFOC Nested 解卡 | `MfocConsoleActivity` / `NewMfocConsoleActivity` / `PhoneMfocConsoleActivity` | Windows 用 mfoc.exe；APK 純實作 |
| D7 | HardNested 高強度 | `HardnestedConsoleActivity`、`tips_hard_request` | 兩邊 |
| D8 | Darkside 支援偵測 | `msg_darkside_support` / `msg_working_darkside_check` | 流程 |
| D9 | 半加密/全加密判斷提示 | `tips_mfcuk_request`（全加密→建議 MFCUK plus） | 流程 |
| D10 | 聯動密鑰（Union Keys） | `union_keys` / `help_union_key`（全加測試、半加測試、讀寫卡收集的 runtime 金鑰庫） | 兩邊 |
| D11 | 保存至歷史金鑰 | `savetoh`「保存至歷史密鑰」、`hiskey_mode`「歷史密鑰」 | 兩邊 |
| D12 | 無漏洞卡標記 | `cs_Static`「無漏洞卡」 | 標記 |
| D13 | 金鑰檔編輯／列表 | `KeyFileEditActivity` / `KeyFileListActivity`、`title_keys_editor`、`select_keys_files` | 兩邊 |

### E. 模擬與特殊模式
| # | 功能 | 類別／字串 | 移植 |
|---|---|---|---|
| E1 | 卡模擬 console | `EmulateConsoleActivity` / `EmuConsoleActivity` / `EmuPN53XConsoleActivity` | APK 優先 |
| E2 | Amiibo 寫入 | `title_amiibo_update`「Write Amiibo」、`title_amiibolink`、`Foomiibo` | APK 優先 |
| E3 | 穿越模式 | `title_crossfirewallmode`「穿越模式」 | APK |
| E4 | 滾動碼測試／寫 GDM | `title_gdmmode`「滾動碼測試」、`write_gdm`「Write Gdm」 | APK |
| E5 | 快閃模式／性能模式 | `quick_change`「快閃模式」、`quick_mode`「性能模式」 | APK |
| E6 | 智閃卡 | `title_autochangemode`「智閃卡」 | APK |
| E7 | 滑動滾動碼模式 | `title_gdmmode`＋`gdmmode`「滾動碼」 | APK |

### F. Tag 資訊與偵測
| # | 功能 | 類別／字串 | 移植 |
|---|---|---|---|
| F1 | Tag Information | `title_information_download`「Tag Info」、`tag_information`、`StdNfcInformationsModel` | 兩邊 |
| F2 | 中國魔術卡偵測 | `msg_special_tag`「Found chinese magic tag」、`msg_normal_tag_found` | 已有（ATQA/SAK 判斷）→ 補提示 |
| F3 | Nfc-list 歷史紀錄 | `NfcListConsoleActivity`、`nfclist`「Nfc-list」、`noneresults` | 兩邊（=我們「紀錄」頁強化） |
| F4 | 無卡/資料無效偵測 | `tag_not_found` / `msg_data_invalid` / `msg_not_data` | 流程 |

### G. Dump 檔工具
| # | 功能 | 類別／字串 | 移植 |
|---|---|---|---|
| G1 | Dump 編輯器（16×64 位元組格點） | `DumpEditActivity`、`title_data_editor` | 兩邊 |
| G2 | Dump 檔案列表（資料夾分類） | `DumpListActivity`、`cts_list_`「Dump檔案列表」、`cts_file_`「檔案分類管理」、CNew/New/Int/Ext | 兩邊 |
| G3 | Dump 檔案對比（橙 X 標差異） | `DiffEditActivity`、`cts_comp_`「Dump檔案對比」、`de_*` 比對流程 | 兩邊 |
| G4 | Dump 導出金鑰 | `cts_export_`「Dump檔案導出密鑰」 | 兩邊 |
| G5 | 格式轉換 | `title_format_convert`「Format Convert」、`tips_convert_*` | 兩邊 |
| G6 | Txt 編輯 | `txt_editor`「TxtEdit」 | 選配 |
| G7 | 從其他 App 分享 dump 檔開啟（SEND/VIEW intent，application/dump MIME） | `DumpEditActivity` intent-filter | APK |
| G8 | 檔案路徑選擇器 | `paul.arian.fileselector.*`、`title_file_path_selector` | APK 用 SAF |

### H. 設備與 Slot
| # | 功能 | 類別／字串 | 移植 |
|---|---|---|---|
| H1 | Slot position 顯示／切換 | `title_slot_pos`「Slot position:」 | 兩邊 |
| H2 | SlotData Clear | `title_slot_clear`「SlotData Clear」 | 兩邊 |
| H3 | Dev Reset | `title_dev_reset`「Dev Reset」、`reset` | 兩邊 |
| H4 | Data Clear | `title_data_clear`「Data Clear」 | 兩邊 |
| H5 | 語言切換（中/英） | `chinese_simple` / `tips_language_change` | 兩邊 |
| H6 | 螢幕常亮 | `toggle_keep_screen_on`、`cs_alwayson_` | APK |

### I. 手機內建 NFC 路徑（APK 專屬）
| # | 功能 | 類別／字串 |
|---|---|---|
| I1 | TECH_DISCOVERED 進入口 | `GeneralNfcDeviceMain` + `@xml/nfc_filter` |
| I2 | 手機 NFC 讀寫 console | `PhonePN53XConsoleActivity`、`PhoneMfocConsoleActivity`、`apd_phone_rw`「手機NFC讀寫器」 |
| I3 | cn.dxl.mifare 全套（MFCUK/Nested/HardNested/PRNG via 手機 NFC） | `StdMifareImpl` + adapters |
| I4 | Tag listen 工具 | `NfcTagListenUtils` |

## 排除清單（雲端／後門／外掛設備）

- **登入／註冊／VIP**：`lg_*`、`rs_*`（32位註冊碼）、`infor_*`、`ms_*`、`cp_*` 密碼修改、`plsvip`、`ch_no_svip`、`pcr532loginActivity`、`pcr532finduActivity`、`pcr532fillinformActivity`、`RegserialnumActivity`（掃描 QR 序號）、`ChangepasswordActivity`、`admin.*` 9 個
- **雲卡平台**：`cc_*`（雲卡須知：公開/私有、金幣 20/60-140、信譽度、VIP 兌換）、`apd_cloud_card`、`CardCloudActivity`、`Cloundlist/Cloundsel`、`gamedownselActivity`、`Userlist`、`Upload/Download/Job/Jobdetail`、`Coin/CoinRange`（金幣商城）、`cs_clouddecode_`「雲解碼」、`cs_upload`
- **更新／遙測**：`UPDATE_APP_KEY` meta-data、`vector.update_app.*`、`OkGoUpdateHttpUtil`、`DownloadReceiver`、`RsaUtils`
- **Termux 終端**：`com.termux.*`（整包內嵌終端機＋RUN_COMMAND service）、`webview_test`
- **外掛讀卡器**：PM3 RDV4 firmware flasher（`tips_flash_pm3`、BootRom/FullImage）、Acr122u raw、Chameleon GP/E GUI（`ChameleonGUIActivity(E)`、`ChameleonSoltAliasesActivity`）
- **雜項 library**：citylist、PictureSelector、UCrop、zxing 掃描、fastjson（除自用）、taobao 連結
- **待定性質**（名稱模糊，第二階段看 code 決定）：`SolveyouneedActivity`、`CustomActivity`、`NeedpubActivity`、`PlistActivity`（傾向本地檔案管理→留在 G2）

## 第二階段結果（2026-12-24，jadx 全量反編譯 5460 檔）

### J. REVG／REVE 協議層（`cn.rrg.chameleon.*`）

| 項目 | 內容 |
|---|---|
| 線格式 | **ASCII 文字 + CRLF**（`HexUtil.getAsciiBytes(checkAT(str))`），115200 8N1 |
| 讀回應 | 讀到 `\n` 再排空 20/40 bytes（byte-timeout 5ms，overall timeout 為參數 ms）；首行 `<code>: <text>` 後接資料行 |
| 回應碼 | 100 OK / 101 OK_WITH_TEXT / 110 WAITING_FOR_MODEM / 120 FALSE / 121 TRUE / 201 INVALID_COMMAND_USAGE / 202 INVALID_PARAMETER / 203 TIMEOUT / 404 UNKNOWN_COMMAND |
| REVG 握手 | `ChameleonExecutor.initExecutor` = `PCRPANDA?`（3500ms）→ isCommandResponse；`initExecutors` = `SETTING=9`（slot 9 = PCR532 原生模式） |
| REVE 握手 | `ChameleonExecutorE` 兩個 init 都是 `versionmy?`（1000ms） |
| 擇一方式 | **由連接 model 決定**（`ChameleonUsb2UartModel` / `ChameleonEUsb2UartModel` / `ChameleonSppUartModel`），非自動偵測 |
| 指令字串 | `ChameleonCMDStr.getCMD4G`（REVG）vs `getCMD4E`（REVE）；52 支：PCRPANDA?、CONFIG=%s/CONFIG?、UID?/UID=%s、GDMMODE=%s、PCRUPLOAD、DOWNLOAD、KEYUPLOAD、KEYDOWNLOAD、CLICK_OFFLINEREAD、RESET、MEMSIZE?、UIDSIZE?、SETTING?/=%d、groups?/=%d、historymode=%s、RSSI?、PCRCLEAR、PCRDETECTION?/=0、IDENTIFY、STORE、LBUTTON=/LBUTTON_LONG=/RBUTTON_LONG=、SAKMODE=、UIDMODE=、FIREWALLMODE=、AUTOCHANGEMODE=、THRESHOLD=（全有 ? getter）；UPLOAD_ENCRYPTED/KEYAUTH/SETKEY/GENKEY 在 REVG 為 null |
| VCUtil 操作 | setMode→`CONFIG=<state>`（1400ms）、setSlotNumber→`SETTING=<0-10>`、offline_read、resetDevice、resetSlotDatas、store、uploadDump、dowmloadDump/Key/detect（XMODEM，1000ms）、getClick/getGroupNumber/getMode/getSize/getUID/getVerson、set*mode 群 |
| Slot／Mode | SETTING 0–10（9=PCR532）；ChameleonSlot：NONE、MF_CLASSIC_1K/4K/1K_7B/4K_7B、MF_DETECTION_1K/4K、ID_EM4100、NTAG215(UL)；setMode 0=NONE 1=1K 2=4K 3=1K_7B 4=4K_7B 6=DETECTION_4K 7=NTAG215 |
| 大檔傳輸 | XModem128/1024；`NewConsoleActivity.upload()` = uploadDump + XModem128 傳 `pcr532_write_optimization.dump` + afterupload |

### A. 連接（實測確認，對照我們 SerialLink）

- `PN532UartConnectActivity` → `DeviceConnectActivity`；models = `PN532Usb2UartModel` + `PN532SppUartModel`；target = `NewMfocConsoleActivity`；要求 ACCESS_COARSE_LOCATION（舊版 USB 列舉）。
- `UsbSerialControl.connect1()`：取 UsbManager 清單**第一台** → openDevice →（無權限則 requestPermission，broadcast `com.rrg.devices.usb_permission_uart`）→ felhr `createUsbSerialDevice` → syncOpen → **115200、8N1、無流控**。
- 插拔廣播：`usb_attach_uart` / `usb_deattach_uart` + `USB_DEVICE_ATTACHED/DETACHED` intent-filter。
- **結論：與我們 Kotlin port 的 SerialLink 參數完全相同** → 相容已確認。

### K. 主主控台 `NewConsoleActivity`（3100 行，layout `act_new_console_layout`）

Spinner `@array/command_select` 14 項：

| # | 項目 | 內部旗標／動作 |
|---|---|---|
| 0 | 其他功能 | — |
| 1 | 讀卡號 | `breadcardnum` → mfoc `-e 1` |
| 2 | 寫卡號 | 彈框輸入 8-hex → `-k 1234<cardnum> -q 1` |
| 3 | 設置雲解碼 | startnum 設定 |
| 4 | 爆破全加密 | `clouddecode.performClick()` → `-R 1` |
| 5 | 單扇區寫卡 | `bwonesector` → `-W <file> -s <sector>` |
| 6 | 鎖UFUID | `lockufuid` → `-U true`（整串取代） |
| 7 | 刪歷史密鑰 | `delhistory` |
| 8 | 讀身份證ID | `read_china_card_id` → `-I true`（整串取代） |
| 9 | 讀單獨扇區 | 開 `PN53XReaderMain` activity |
| 10 | 知一密破解 | （libmfkey32/v2/v3/v4 + libcrapto1） |
| 11 | 輸入註冊碼 | 雲端登入（排除） |
| 12 | 親臨卡模式 | `qinlin` → `-Q 2` / `-j 2` |
| 13 | 親臨18模式 | `qinlin_18` → `-Q 3 -k 2612C6DE84CA -k 707B11FC1481`（18 扇區兩把硬編碼金鑰） |

按鈕全錄（40 支）：btnStart/btnStop/btn_abort/btnbsl/btnocom/btnformat/btndetread/btngdmcard/clouddecode/btnbfull/btn_readid/btn_writeid/btnwhid/btnrhid/btn_writeidnum/btn_mode/btnkeys/btnupload/btnClearMsg/btnGui、onekeyread/onekeywrite(+_tt)、readid_tt/writeid_tt/readhid_tt/writehid_tt、calssic_mode、switchmode、phone_ring_write、write_zero_uid、bslsetdetect、always_on、pcrgp_go、after_detect_read、btn_compare、nobugcard、hexwid、step1–4 進度。
btnStart → `IORedirector.clearStdIN()` → priority-9 thread `startTest(mCMD)`（native `ICommandTools.startExecute(String)` 收**原始 CLI 字串**）。

### L. mfoc CLI 旗標總表（`NewMfocConsoleActivity.startTest` 954–1091 行）

基底：`mfoc -O <dump> -x <classid> -X 7 -u <idnickfile2>`（historymode＋keyfile 存在＋非讀寫卡號時加 `-f <keyfile>`）

| 旗標 | 來源 | 意義 |
|---|---|---|
| `-f <keyfile>` | historymode | 用金鑰檔 |
| `-F 1 -W <dump>` | btnformat | 格式化＋回寫 |
| `-H 1` | quickmode／寫回預設 | 快速模式 |
| `-r 1` | breadidcard | 讀 ID 卡 |
| `-i 1` / `-i 0` | whid / rhid | 寫／讀 HID |
| `-w <num>` | bwritecard | 寫卡號（十進位） |
| `-d <num>` | bwritehexid | 寫 hex ID |
| `-j 1/2/3` | direct_read／qinlin／qinlin_18 | 直讀模式；3=18 扇區親臨（附兩把 `-k` 金鑰） |
| `-e 1` | breadcardnum | 讀卡號 |
| `-Q 2/3` | qinlin／qinlin_18 | 親臨模式（3 附兩把金鑰） |
| `-k 1234<cardnum> -q 1` | 寫卡號彈框 | 1234 前綴寫卡號 |
| `-I true` | read_china_card_id | 讀中國身分證（整串取代） |
| `-Z 1` | write_uid | 寫 UID |
| `-U true` | lockufuid | 鎖 UFUID（整串取代） |
| `-m <keydb> -n <start>` | cloud_read_card | 密鑰檔解卡（官方來源 `http://129.204.205.124/sec/key.bin`，**可本地化**） |
| `-R 1` | fuckfull | 爆破全加密 |
| `-X 22` | bnobugcard | 無漏洞卡 |
| `-W <file> -s <sector>` | bwonesector | 單扇區寫 |
| `-g 3 -W <file>` | gdmcard | GDM／amiibo 寫入 |
| `-H 1 -W <file>` | 預設寫回 | 全寫回；寫前 `DumpUtils.readDumpBeans[0]` 驗 block0 BCC（substring(0,10) 驗證、10–12 為 BCC byte） |

Classid 閘：`readclassid` → 普通用戶／VIP用戶／超級VIP用戶；VIP+ 驗 username/password（雲端 part，移植時寫死）。

### M. Native 工具指令字串（`ICommandTools.startExecute(String)` ＝原始 CLI）

| 工具 | lib | 指令 |
|---|---|---|
| MfocTools | libmfoc.so | 見 L 表；舊版另有 `mfoc -O <dump> [-f keys]`、`-I true`、`-U true`、`-m <keyfile>` |
| MfcukTools | libmfcuk.so | `mfcuk -C -R 0:A -w 6 -v 2` |
| HardnestedTools | libhard.so | console 手動輸入；輸出解析 regex ` {2}Remains: \w \[[A-Za-z0-9]+\]` |
| NfcListTools | libnfclist.so | `nfclist -v` |
| EmulateTools | libemulate.so | `emulate -O <dump> -f <history.key.txt> -x <usergroup>`／`emulate -O <dump> -x <usergroup>`／`emulate <uid>`；usergroup：普通=1 VIP=2 SVIP=3 |
| SpclMf | libmfclassic.so | JNI MifareAdapter（手機 NFC 路徑） |

### N. 寫卡演算法（`AbsTagWriteModel`，已於第一階段確認）

扇區**降冪**、trailer 塊先寫、key A then B；trailer 寫完後下一扇區金鑰從 dump 重切（`substring(0,12)` key A、`substring(20,32)` key B）；block 0 僅在 writeUid 旗標時寫；正向模式 z2「從0依序寫入」。

### O. XModem 大量傳輸＋Foomiibo（第三階段分析，Phase 3 移植來源）

**XModem128 線格式**（`cn.rrg.chameleon.xmodem.XModem128`，SOH=0x01、128-byte block、8-bit checksum、EOT=0x04、ACK=0x06、NAK=0x15、CAN=0x18、mErrorMax=20、dataall=4096 bytes）：

- **recv(out)**：先送 NAK；loop errors≤20 讀 byte — EOT→（errors≠0：CAN,CAN,false｜else out.write(dataall)、CAN、ACK、true）；非 SOH→errors++、NAK×2；SOH→seq(b3)、~seq(b4)、128 sector、chksum(b5)：b3≠expected→errors++、NAK×2；else b++ 後驗 `b3+b4 == -1` 與 checksum→NAK×2；全過→ACK＋`arraycopy(sector → dataall[(b-2)*128])`。Read exception→只 NAK（errors 不加）。迴圈耗盡→CAN、false。
- **send(in)**：seq=1；read ≤128；n≤0→EOT loop（寫 EOT 讀到 ACK）→true；n<128→補 0xFF；retry <20：寫 SOH+seq+(255−seq)+data+chksum（132B）、flush、blocking 讀 ACK：ACK→break；NAK→同 seq 重試；CAN/其他→false。**忠實保留 bug**：20 次重試失敗後仍 falls through 推進 seq。
- `cancel()`＝單一 CAN。

**REVG 線格式**（`ChameleonCMDStr`）：`PCRUPLOAD`／`DOWNLOAD`／`KEYUPLOAD`／`KEYDOWNLOAD`／`RESET`／`PCRDETECTION?`／`PCRDETECTION=0`／`GDMMODE=%d`／`GDMMODE?`。

**呼叫流程**（`ChameleonGUIActivity`）：

| 流程 | 位置 | 內容 |
|---|---|---|
| downloadFinallly(i) | L1112 | DOWNLOAD trigger → recv(65536 BAOS) → 失敗 toast+cancelXmodem；成功寫 raw bytes [0,i) **含 header 不裁剪** → cancelXmodem → 開 DumpEdit。i 由大小選擇器：MF_1K→1024、MF_4K→4096、NTAG_215→1024 |
| downloadkey | L1157 | KEYDOWNLOAD → recv → copyOfRange(0,2048)；count=`toIntFrom2Byte`（big-endian b0<<8\|b1）；2..340 → 寫 gpkey.bin＋gpkey.txt（每把 6 bytes，i*6+2 起 5 bytes→10 hex，BCC 捨棄）＋「密鑰下載成功」；count 越界→toast「數據大小有誤」＋**不送 cancelXmodem**（忠實 quirk） |
| downloaddetFinallly | L1152 | PCRDETECTION? → recv → count=前 2 bytes，<4→無結果；官方解析走 `ChameleonDetection.detectMFDecrypt`（1.5MB 表） |
| upload() | L2315＋L3057–3176 | GDMMODE=0（SET_READONLY）→ PCRUPLOAD → 選檔 readBytes → send → afterupload（GDMMODE=0）→ store_data("0") → getInfo_simple。取消選檔→afterupload+cancelXmodem＋「沒有選擇檔案，將關閉通道!」 |
| key-upload | i==2 | KEYUPLOAD → kh_upload 檔（每行 12-hex，遇第一行 null/長度≠12 停；list 先 seed `"000000000000"`，cap 384；size==1→「檔案選擇誤誤，沒有任何密鑰」）→ payload = ASCII `"%04x" size` + 各 12-hex 行 ASCII → send → setHistorymode("1") |

**硬嵌套（hardnested）結論**：`HardnestedConsoleActivity` 是 console wrapper（`new HardnestedTools()` 純 JNI native、無 intent extras、無 REVG 指令），arg 格式在 .so 內→**不可移植到 Kotlin**，列為限制（Windows `mfoc.exe -R` 覆蓋）。

**Foomiibo**（`cn.rrg.rdv.activities.tools.Foomiibo`）：532-byte amiibo dump — [0]=uid[8]、[1..7]={72,15,-32,-15,16,-1,-18}、[40..43]={-91,0,0,0}、[468..476]=9B 隨機 UID（uid[0]=4、uid[3]=BCC、uid[8]=XOR uid[4..7]）、[488..519]=32 random bytes、輸入 32-hex（16B）同時寫 [84..99] 與 [476..491]、[520..523]={1,0,15,-67}、[524..527]={0,0,0,4}、[528..531]={95,0,0,0}。instance overload `generateData(long)`＝十進位字串以 hex 解析（忠實 quirk）。

### P. 第三方開源對照：OpenRevGP（GitHub 研究，2026-12-24）

[`AuroraRAS/OpenRevGP`](https://github.com/AuroraRAS/OpenRevGP)（GPL-3.0，bash `chat`＋`rx`/`sx`）— **同一台硬體**（README 明言 ChameleonMini RevGP = "PCR Panda V2.0" = pcr532）的開源 host program，功能：dump upload/download＋detection data download。

**優點（對本專案的價值）**：

1. **同協議的獨立第二實作** — chat scripts 交叉驗證 Rev.kt 的 REVG 線格式全部吻合：`PCRPANDA?`→`OK WITH TEXT`／`COM.`、`DOWNLOAD`／`PCRUPLOAD`／`PCRDETECTION?`→`WAITING FOR XMODEM`、ABORT 字串 `200:UNKNOWN COMMAND`／`201:INVALID COMMAND USAGE`。官方 APK 之外的第二證據來源。
2. **`DetectionData.c` — 偵測記錄的開源 parse 結構（最大gain）**：packet = uint16 length（含自身 2 bytes）＋依序 units；每 unit = `magic`、`len_unit`、`type`、`block`、`uid`(u32 BE)、`nt`、`nr`、`ar`(u32 BE)；stride = `len_unit + 2`。我們 `downloadDet()` 現在只存 raw bytes → 移植這個結構後可列出每張卡的 UID/nonce，直接餵 **`mfkey32v2`**（RfidResearchGroup/proxmark3 `tools/mfc/card_reader/mfkey32v2.c`，README 官方用法：`mfkey32v2 <uid> <nt> <nr> <ar> <nt2> <nr2> <ar2>`）做金鑰恢復 — detection→key 攻擊鏈的 parse 端完全開源，等價於官方 `detectMFDecrypt` 那張 1.5MB 表的替代品。
3. **`UID=<uid>` 指令**（`-su` 選項）— 設定 currently-active slot 的 UID，**我們 RevCmd map 沒有的指令**，未來可補「寫 UID 到 slot」。
4. **slot/group 語義確認** — `SETTING=<slot>` 是 slot 選擇（我們初始化用的 SETTING=9 即選 slot 9）、`groups=<n>` 選 slot group。
5. **PCRCLEAR 語義修正** — OpenRevGP 的 detection-clear 分兩支：清 **current slot** ＝ `PCRCLEAR`、清 **全部 slot** ＝ `PCRDETECTION=0`。即 `PCRCLEAR` 清的是該 slot 的**偵測記錄**（非 sim 卡片資料）— 我們 DualFreqFragment PCRCLEAR 按鈕的說明文字可據此修正。
6. **最小參考實作** — 一支 ~150 行 bash 證明整條 XModem 通道用標準 Unix 工具（chat/rx/sx）即可打通，不需要官方客戶端與雲端伺服器（官方軟體「bulky、obscure、proprietary、依賴會下線的 offline servers、不相容 Linux」正是它的動機）→ Linux/box 路徑的現成對照。

**✅ 已整合（2026-12-24，Phase 4）**：②③⑤ 三項落地雙平台 —

- **DetectionData parse**：`DetectionData.kt`（Android）＋`revg.py det_parse/det_report`（Windows）。Unit 結構／stride／邊界檢查照 DetectionData.c；count＝前 2 bytes LE；輸出＝unit 表＋同 (uid, block) 分組的 mfkey32v2 候選行（需兩組 nonce）。Android：Dump 分頁「下載偵測記錄」保留 raw 存檔＋新 `tvDet` 顯示報告；Windows：REVG 面板 `txt_rev_out` 顯示＋存 `pcr532_detection.bin`。
- **`UID=<hex>`**：Android 雙頻分頁 REVG 面板新增「寫入 UID」EditText dialog（`Rev.setUid` 既有）；Windows REVG 面板「寫入 UID（UID=）」按鈕（QInputDialog＋hex 驗證）。
- **PCRCLEAR 語義**：雙平台按鈕說明修正為「清本 slot 偵測記錄（不動卡片資料）」；新增「PCRDETECTION=0 清全部偵測記錄」按鈕（Android `Rev.clearDetLog`／Windows `revg.clear_det_log`）。
- **Windows REVG 面板**（雙頻檢測分頁）：新檔 `revg.py`＝REVG ASCII 層（request/parse/exec，drain 語意照官方）＋XModem-128 recv 忠實移植＋偵測解析；`main.py` 新增 10 顆按鈕（初始化 SETTING=9＋PCRPANDA?／讀狀態／OFFLINEREAD／IDENTIFY／STORE／PCRCLEAR／清全部偵測／下載偵測記錄→parse／寫入 UID／自由指令）＋Worker kinds `revcmd`/`revdet`（釋放 PN532→raw serial→結束重連，同 vendorcmd 模式）；逾時表 PCRPANDA? 3.5s、IDENTIFY/OFFLINEREAD 7s、PCRCLEAR 2s。
- 驗證：雙平台語法＋offscreen smoke 通過（11 widgets、合成 packet 之 det_parse/report unit test、Rev.parse）；APK 重建 7.07 MB（DEX 驗含 DetectionData/actRevUid/btnRevClearAll/tvDet）→ `pcr532-android.apk`。**卡片實測未跑**（REVG 面板、XModem 偵測下載、UID 寫入）。

## 移植優先序（第二階段修訂）

1. **Windows（最快，mfoc.exe 已在 `pcr532-extract`）**：做 L 表旗標按鈕 — 讀卡號 `-e 1`、寫卡號 `-w`/`-k 1234… -q 1`、單扇區寫 `-W -s`、全寫回 `-H 1 -W`、鎖 UFUID `-U true`、讀身分證 `-I true`、爆破全加密 `-R 1`、GDM `-g 3`、無漏洞卡 `-X 22`；寫回前 BCC 檢查。
   **✅ 已完成（2026-12-24）**：`main.py` 新增「官方指令」分頁 — 17 顆按鈕直打 vendor mfoc.exe 旗標（含 `-m -n` 金鑰檔解卡、`-r 1`、`-Z 1`、親臨卡/親臨18），Worker kind `vendorcmd` 串流輸出到分頁輸出窗；全寫回前驗 block0 BCC（不符→問答確認）；0-byte dump 擋下；`-O` 自動補（vendor build 必要）；跑時釋放 COM 埠、結束自動重連並載入輸出 dump。缺 `-u/-i/-d`（vendor build 無此旗標）。語法檢查＋offscreen smoke＋實機啟動測試通過。
2. **APK（無 native lib → 兩條路）**：
   - a. **REVG 協議 port**（J 表）：PCRPANDA?/SETTING=9/CONFIG?/UID?/offline_read/STORE/reset — 主控台設備操作全可純 Kotlin 重現。
      **✅ 已完成（2026-12-24，Phase 2）**：`D:\LAB\Pcr532Android` 新增 `Rev.kt`（REVG ASCII 協議層：request/parse/exec + 官方指令超時 + ChameleonResult 解析 + RevType/RevClick 表），SerialLink 加 `gated()` 獨佔門（REVG 文字操作 vs Pn532 幀操作不交錯），Hub 加 `rev` 欄位；連線時自動 `PCRPANDA?` 探測；雙頻分頁新增 REVG 面板六顆按鈕（初始化 SETTING=9／讀狀態 CONFIG·UID·Slot·按鍵·模式全查／OFFLINEREAD 離線讀卡→hex 收進 Dump／IDENTIFY／STORE 寫回／PCRCLEAR，STORE·PCRCLEAR 有確認-dialog）。`assembleDebug` 通過，APK 6.74 MB 已複製回 `pcr532-android.apk`（DEX 驗含 Rev/OFFLINEREAD/PCRPANDA?/PCRCLEAR）。**卡片實測未跑**（REVG 初始化／狀態／OFFLINEREAD 待手機 OTG 實測）。XModem（PCRUPLOAD/DOWNLOAD/KEY*）留 Phase 3。
   - b. 讀寫/解卡走 pn532.py 已 port 的 SerialLink 幀＋金鑰檢查（6 支內建 key + 金鑰檔 regex `[A-Fa-f0-9]{12}`）。
3. **其餘 console**：hardnested 參數格式、Foomiibo amiibo block 格式、XModem 上傳（選配）。
   **✅ 已完成（2026-12-24，Phase 3）**：`XModem.kt`（XModem128 recv/send/cancel 忠實移植＋LinkInputStream 從 Reader buf 取 RX、per-read timeout、overall deadline watchdog）；`SerialLink` 加 `rawWrite()`（port.write 直送）；`Rev.kt` 加 orchestration — `downloadDump(size)`（DOWNLOAD→recv→裁剪）、`downloadKey()`（KEYDOWNLOAD→count 驗證→gpkey 解析 10-hex/把）、`uploadDump(data)`（GDMMODE=0→PCRUPLOAD→send→afterupload）、`uploadKey(payload)`（KEYUPLOAD→send→setHistoryMode=1）、`downloadDet()`（PCRDETECTION?→recv）、`parseKeyFile`/`buildKeyPayload`；`Foomiibo.kt`（532B amiibo 產生器忠實移植）；Dump 分頁新增 XModem 卡片 5 顆按鈕（下載 dump 含 1024/4096 大小選擇、上傳 dump、下載/上傳金鑰、下載偵測記錄）＋Foomiibo 產生器；缺陷修正：DualFreqFragment `logListener` 未註冊→`onViewCreated` 註冊／`onDestroyView` 移除。`assembleDebug` 通過→APK 7.07 MB（DEX 驗含 XModem128/LinkInputStream/Foomiibo/rawWrite）。**卡片實測未跑**。Hardnested＝JNI-only 限制（Windows `-R 1` 覆蓋）。

## 證據檔

- `C:\Users\Mark\AppData\Local\Temp\opencode\jadx\src\sources\` — jadx CLI 1.5.7 全量 Java 反編譯（5460 檔，135 errors 屬正常）
- `C:\Users\Mark\AppData\Local\Temp\opencode\apktool-out\` — apktool 3.0.3 完整 decode（res/manifest/smali；`res/values/arrays.xml` 含全部字串陣列）
- `...\opencode\rea\dump_arrays.js` — Node 24 陣列 dump 腳本（避開 PS5.1 UTF-8 亂碼）
- `C:\Users\Mark\AppData\Local\Temp\opencode\rea\resources.json` — manifest＋760 strings 完整 Evidence
- `__records_0__normalized_result_strings.txt` — 字串表（UTF-8 clean）
- Evidence cache：`C:\Users\Mark\.cache\rea\evidence\108b7dc8...json`（package summary）
- REA wrapper：`C:\Users\Mark\AppData\Local\Temp\opencode\rea\rea.ps1`（自動帶 Node 24 / jadx JAR / apktool）
