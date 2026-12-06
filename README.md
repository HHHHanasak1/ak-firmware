# ak-firmware

Unofficial archive of Astell&Kern player firmware, taken from the official update server and
decrypted into the **standard Android A/B OTA zip** (`payload.bin` + `META-INF`, original signature intact).

非官方的 Astell&Kern 播放器固件存档：从官方更新服务器拉取，解密成**标准 Android A/B OTA 包**（原厂签名不变）。

A GitHub Action checks the server every day. The server only offers the newest build of each
model, so every new build is published here as soon as it appears; releases are named by date.

服务器每个型号只提供最新版本，Action 每天检查一次，发现新版本就发布到 Release（按日期命名）。

## Models / 型号

<!-- table:start -->
| Model | Latest archived | Release |
|---|---|---|
| SP3000 | SP3000.USR.1533 | [20261206](../../releases/tag/20261206) |
| SP3000T | SP3000T.USR.1263 | [20261206-2](../../releases/tag/20261206-2) |
| SP3000M | SP3000M.USR.1312 | [20261206-2](../../releases/tag/20261206-2) |
| SP4000 | SP4000.USR.1063 | [20261206-2](../../releases/tag/20261206-2) |
| SP4000T | SP4000T.USR.1103 | [20261206-2](../../releases/tag/20261206-2) |
| SE300 | SE300.USR.1260 | [20261206-2](../../releases/tag/20261206-2) |
| KANN_ULTRA | KANN_ULTRA.USR.1510 | [20261206-2](../../releases/tag/20261206-2) |
| PD5 | PD5.USR.1005 | [20261206-2](../../releases/tag/20261206-2) |
| PD10 | PD10.USR.1031 | [20261206-2](../../releases/tag/20261206-2) |
| PD20 | PD20.USR.1022 | [20261206-2](../../releases/tag/20261206-2) |
| PS10 | PS10.USR.0820 | [20261206-2](../../releases/tag/20261206-2) |
<!-- table:end -->

Archived: the SP3000 generation and newer (SP3000 / SP3000T / SP3000M / SP4000 / SP4000T, SE300,
KANN ULTRA, PD5 / PD10 / PD20, PS10). `ak_fw.py get <model>` also works for most other models on the server.

收录 SP3000 这一代及之后的机型；其他型号也可以用 `ak_fw.py get <型号>` 在本地拉取。

## Using a package / 使用

- List partitions or extract images: any `payload.bin` dumper (e.g. `payload-dumper-go`).
- The zip is what the player itself installs (`update_engine`); it is not modified.

## Run it yourself / 本地运行

```
pip install cryptography
python ak_fw.py list                         # current build of every model on the server
python ak_fw.py get sp3000 --out fw          # download + decrypt -> fw/sp3000_<build>/SP3000_<ver>_<build>.zip
python ak_fw.py get sp3000 --extract         # also dump payload.bin (needs payload-dumper on PATH)
python ak_fw.py decrypt update.hex           # an update.hex you already have
```

### Format

`update.hex` = the OTA zip encrypted in 16 KiB chunks with AES-128-ECB (the last partial chunk is
plain). Key = `"<PROJECT>KOR"` padded with `_` to 16 bytes, `PROJECT` = `ro.boot.project_name`
(e.g. `SP3000KOR_______`; SP3000T uses `sp3000r`, SE300 `se300b`, PD10 `ps10`).
The player decodes by running AES *encryption* over the chunks.

## Disclaimer

Not affiliated with Astell&Kern or Dreamus. The firmware is their property; this repository only
mirrors what their public update server hands out to every device. Flash at your own risk.
