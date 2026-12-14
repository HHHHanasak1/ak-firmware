# ak-firmware

Unofficial archive of Astell&Kern player firmware, taken from the official update server and
decrypted into the **standard Android A/B OTA zip** (`payload.bin` + `META-INF`, original signature intact).

非官方的 Astell&Kern 播放器固件存档：从官方更新服务器拉取，解密成**标准 Android A/B OTA 包**（原厂签名不变）。

A GitHub Action checks the server every day. The server only offers the newest build of each
model, so every new build is published here as soon as it appears. One release per model and
version: tag `sp3000-1.53`, title `SP3000 1.53 (1533)`
(1533 = A&K's internal build number of 1.53). Older builds that are no longer on the
server are added by hand (`ak_fw.py publish`) after their OTA signature has been checked against the
signing certificate of the official packages (`certs/`).

服务器每个型号只提供最新版本，Action 每天检查一次，有新版本就发布。每个型号的每个版本一个
Release（tag `sp3000-1.53`，标题 `SP3000 1.53 (1533)`，括号内为内部构建号）。服务器上已经没有的旧版本手动补充，
上传前都会用官方包的签名证书校验 OTA 签名。

## Models / 型号

<!-- table:start -->
| Model | Latest | Archived builds |
|---|---|---|
| SP3000 | 1.54 | [1.54](../../releases/tag/sp3000-1.54), [1.53](../../releases/tag/sp3000-1.53), [1.52](../../releases/tag/sp3000-1.52), [1.42](../../releases/tag/sp3000-1.42), [1.36](../../releases/tag/sp3000-1.36) |
| SP3000T | 1.27 | [1.27](../../releases/tag/sp3000t-1.27), [1.26](../../releases/tag/sp3000t-1.26) |
| SP3000M | 1.32 | [1.32](../../releases/tag/sp3000m-1.32), [1.31](../../releases/tag/sp3000m-1.31) |
| SP4000 | 1.07 | [1.07](../../releases/tag/sp4000-1.07), [1.06](../../releases/tag/sp4000-1.06), [1.00](../../releases/tag/sp4000-1.00) |
| SP4000T | 1.11 | [1.11](../../releases/tag/sp4000t-1.11), [1.10](../../releases/tag/sp4000t-1.10) |
| SE300 | 1.26 | [1.26](../../releases/tag/se300-1.26) |
| KANN ULTRA | 1.51 | [1.51](../../releases/tag/kann_ultra-1.51) |
| PD5 | 1.00 | [1.00](../../releases/tag/pd5-1.00) |
| PD10 | 1.03 | [1.03](../../releases/tag/pd10-1.03) |
| PD20 | 1.02 | [1.02](../../releases/tag/pd20-1.02) |
| PS10 | 0.82 | [0.82](../../releases/tag/ps10-0.82) |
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
python ak_fw.py verify some.zip              # OTA signature check against certs/
python ak_fw.py publish sp3000 1.42.hex 1.36.zip   # add old builds (needs gh, push access)
```

### Format

`update.hex` = the OTA zip encrypted in 16 KiB chunks with AES-128-ECB (the last partial chunk is
plain). Key = `"<PROJECT>KOR"` padded with `_` to 16 bytes, `PROJECT` = `ro.boot.project_name`
(e.g. `SP3000KOR_______`; SP3000T uses `sp3000r`, SE300 `se300b`, PD10 `ps10`).
The player decodes by running AES *encryption* over the chunks.

## Disclaimer

Not affiliated with Astell&Kern or Dreamus. The firmware is their property; this repository only
mirrors what their public update server hands out to every device. Flash at your own risk.
