# Metodología y Biblioteca de Investigación de Módems, Routers y ONTs

Esta guía ordena los proyectos de investigación comunitaria y herramientas de referencia útiles para estudiar tu propio equipo de red de forma segura (trabajando siempre sobre copias y dentro de tu red autorizada) y traducir esos hallazgos en nuevos drivers para `openmodem`.

---

## Flujo de trabajo recomendado (orden práctico)

1. **Definir el objetivo exacto**: automatizar DNS con filtrado familiar (`openmodem`), respaldar/restaurar configuración, habilitar modo bridge o estudiar un formato de respaldo son objetivos distintos con niveles de riesgo distintos.
2. **Identificar el equipo con precisión**: fabricante, modelo exacto, revisión de hardware, versión de firmware y SoC/chipset (`openmodem discover` + `openmodem recon capture`).
3. **Obtener evidencia mínima sin modificar el equipo**: cabeceras HTTP, mapas estáticos de UI/i18n (`lang.js`), o dos respaldos exportados cambiando **un único ajuste inocuo** (por ejemplo, el nombre de una red de pruebas).
4. **Trabajar sobre copias**: analizar estructura, compresión, entropía, avalancha criptográfica y checksums con `openmodem recon diff-backup <A> <B>`.
5. **Comparar primero por SoC/familia de firmware y después por modelo**: muchos equipos de operadores distintos comparten RDK-B (Comcast/Broadcom), Homeware (OpenWrt), Realtek RTL960x o Dopra/VRP.
6. **Validar con una prueba pequeña y reversible**: primero `--dry-run`, respaldo previo y verificación causal con `openmodem check`.

---

## 1. Casos de estudio principales por plataforma

| Proyecto | Plataforma / Enfoque | Qué aporta para `openmodem` |
| --- | --- | --- |
| [jclehner/bcm2-utils](https://github.com/jclehner/bcm2-utils) | Cablemódems **Broadcom** (incluye perfiles `F@st 3890`, `CGA4233`, `TC7200`, `TC7210`) | Referencia directa para la familia **Sagemcom F@ST 3890**: enseña a separar configuración, NVRAM, bootloader y firmware (`bcm2cfg` / `bcm2dump`). |
| [logon84/Hacking_Huawei_HG8012H_ONT](https://github.com/logon84/Hacking_Huawei_HG8012H_ONT) | ONT **Huawei HG8012H** | Proceso completo de principio a fin: encabezados propietarios, extracción SquashFS y validación de tamaños/integridad. |
| [Anime4000/RTL960x](https://github.com/Anime4000/RTL960x) | ONTs **Realtek RTL960x** (`VSOL V2801F`, `UFiber Instant`, etc.) | Matriz por SoC/variante y carpeta `Tools/emulator` (`qemu-user-static`) para estudiar binarios fuera del equipo físico. |
| [hack-technicolor/hack-technicolor](https://github.com/hack-technicolor/hack-technicolor) | Gateways **Technicolor / Vantiva** (Homeware / OpenWrt) | Clasificación por familia de firmware antes de elegir procedimiento ([docs](https://hack-technicolor.readthedocs.io/en/stable/)). |
| [stdw/cm-sdr](https://github.com/stdw/cm-sdr) | Cablemódem Motorola MB7220 (Broadcom BCM3383) | Documenta cómo funciones internas de diagnóstico revelan capacidades del chip más allá de la UI básica ([artículo](https://stdw.github.io/cm-sdr/)). |
| [rikka0w0/Arris-CM8200B-Reverse-Engineering](https://github.com/rikka0w0/Arris-CM8200B-Reverse-Engineering) | Cablemódem **Arris CM8200B** | Mapa verificable de memoria y estructuras decodificadas con evidencia trazable. |

---

## 2. Análisis de respaldos de configuración (prioridad alta para drivers)

Cuando la WebUI permite exportar configuración, el experimento inicial es guardar dos respaldos cambiando solo una opción inocua y ejecutar `openmodem recon diff-backup a.bin b.bin`:

- [mkst/zte-config-utility](https://github.com/mkst/zte-config-utility) — Decodificación y reconstrucción verificada de `config.bin` en ZTE (`F670L`, `F680`, ver `SUPPORT.md`).
- [thedroidgeek/nokia-router-cfg-tool.py](https://gist.github.com/thedroidgeek/80c379aa43b71015d71da130f85a435a) — Desempaquetado y reconstrucción de respaldos Nokia/Alcatel-Lucent (`G-240W-A`).
- [mattimustang/optus-sagemcom-fast-3864-hacks](https://github.com/mattimustang/optus-sagemcom-fast-3864-hacks) — Notas y utilidades sobre Sagemcom `F@ST 3864` (ejemplifica cómo los cambios de cifrado entre firmwares rompen decodificadores antiguos).
- [SapitoSucio/Telmex-nt](https://github.com/SapitoSucio/Telmex-nt) — Utilidad local enfocada en extraer parámetros propios desde un respaldo de ONT Huawei.

---

## 3. Otros casos y herramientas de referencia

### Casos adicionales por técnica
- [PururinCollective/Hacking_Huawei_HG8240H5_ONT](https://github.com/PururinCollective/Hacking_Huawei_HG8240H5_ONT) — CLI, servicios y límites reales de UART de solo lectura.
- [hwti/G-010S-A](https://github.com/hwti/G-010S-A) — Diferencias entre versiones de firmware uImage/SquashFS (Lantiq/OpenWrt) en formato SFP.
- [djGrrr/8311-was-110-firmware-builder](https://github.com/djGrrr/8311-was-110-firmware-builder) — Automatización reproducible de construcción de firmware comunitario.
- [nox-x/TG3442DE-Teardown](https://github.com/nox-x/TG3442DE-Teardown) — Inventario físico documentando componentes confirmados vs pendientes.
- [frontal1660/archer-c7-firmware-reverse](https://github.com/frontal1660/archer-c7-firmware-reverse) — Pruebas temporales desde RAM antes de escribir flash.
- [coolrecep/Huawei-ONT-Firmware-Reverse-Engineering-Research](https://github.com/coolrecep/Huawei-ONT-Firmware-Reverse-Engineering-Research) — NAND, OOB, UBI y SquashFS en Huawei Dopra/VRP.

### Herramientas generales de análisis offline
- [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk) y [onekey-sec/unblob](https://github.com/onekey-sec/unblob) — Reconocimiento de firmas, entropía y extracción recursiva de contenedores.
- [NationalSecurityAgency/ghidra](https://github.com/NationalSecurityAgency/ghidra) — Desensamblado y decompilación multi-arquitectura.
- [e-m-b-a/emba](https://github.com/e-m-b-a/emba) y [pr0v3rbs/FirmAE](https://github.com/pr0v3rbs/FirmAE) — Inventario automatizado y emulación de firmware.
- [flashrom/flashrom](https://github.com/flashrom/flashrom) — Adquisición y respaldo físico de memorias flash.
- [openwrt/openwrt](https://github.com/openwrt/openwrt) — Código fuente y soporte oficial para routers secundarios (compatible directamente con el driver `openwrt_luci` de `openmodem`).

### Bibliotecas comunitarias por modelo/fibra
- **Hack GPON**: [GitHub](https://github.com/hack-gpon/hack-gpon.github.io) · [Sitio](https://hack-gpon.org/)
- **PONwiki**: [GitHub](https://github.com/up-n-atom/PONwiki) · [Sitio](https://pon.wiki/)
