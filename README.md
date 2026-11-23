# OpenModem

Herramientas modulares en **Vlang** para auditar, investigar y automatizar la configuración de **DNS con filtrado familiar** (empezando por [**OpenDNS FamilyShield**](https://www.opendns.com/setupguide/#familyshield)) en cualquier módem o router doméstico, iniciando con soporte de primera clase para el **Sagemcom F@ST 3890 V3 (izzi / RDK-B)** y **OpenWrt / LuCI**.

> **Seguridad y transparencia**: `openmodem` nunca guarda contraseñas en disco ni intenta evadir controles de acceso. Trabaja únicamente con credenciales suministradas por el propietario del equipo, ejecuta simulaciones (`--dry-run`) por defecto antes de escribir cambios y mantiene una política estricta de **0 archivos temporales** residuales.

---

## ¿Qué problema resuelve?

Configurar filtrado de contenido para menores en un módem real suele fallar por 4 puntos ciegos clásicos que los scripts simples ignoran:

1. **Fuga silenciosa por DNS IPv6 (dual-stack)**: muchos módems de operador (como el Sagemcom F@ST 3890 V3 en izzi) entregan DNS IPv6 del ISP (`2001:1278::38`, `2001:4860:4860::8888`) junto con el DNS IPv4. Si solo cambias IPv4, los dispositivos dual-stack (Windows, Android, iOS) siguen consultando por IPv6 y **omiten el filtro**.
2. **Proxies transparentes DNS del ISP (puerto 53)**: algunos operadores interceptan tráfico UDP/53 aunque cambies los servidores DNS. `openmodem check` falsifica esta hipótesis mediante sondas RFC 1035 directas incluyendo `TXT debug.opendns.com`.
3. **Bloqueo de campos DNS por firmware del operador**: algunos firmwares ISP dejan DNS en solo lectura. `openmodem` detecta dinámicamente la editabilidad real del DOM/AJAX y calcula el **frente de Pareto óptimo** (`vnsga`) de remediación (módem dual-stack, fallback local en SO o modo bridge + OpenWrt).
4. **Diversidad de módems y firmwares**: en lugar de depender de scrapers rígidos, `openmodem` clasifica módems con un **clasificador bayesiano *log-odds* + ganancia de información esperada (EIG)**, sintetiza un **blueprint declarativo de protocolo WebUI** y ofrece herramientas **LeanREA** para analizar respaldos binarios (`diff-backup` con entropía de Shannon, firmas mágicas, CRC32 y prueba binomial de avalancha).

---

## Perfiles DNS integrados

Por defecto se utiliza **OpenDNS FamilyShield** (sin cuenta ni suscripción):

| Perfil (`--profile`) | IPv4 | IPv6 | Bloqueo automático |
| --- | --- | --- | --- |
| `opendns-familyshield` *(default)* | `208.67.222.123`, `208.67.220.123` | `2620:119:35::123`, `2620:119:53::123` | Adultos + Phishing + Malware |
| `cloudflare-family` | `1.1.1.3`, `1.0.0.3` | `2606:4700:4700::1113`, `2606:4700:4700::1003` | Adultos + Malware |
| `adguard-family` | `94.140.14.15`, `94.140.15.16` | `2a10:50c0::bad1:ff`, `2a10:50c0::bad2:ff` | Adultos + Anuncios + Rastreadores |
| `cleanbrowsing-family` | `185.228.168.168`, `185.228.169.168` | `2a0d:2a00:1::`, `2a0d:2a00:2::` | Adultos + Proxies/VPN + SafeSearch |

También puedes pasar servidores personalizados con `--dns4 <IP> --dns6 <IP>`.

---

## Arquitectura en dos fases (Papers → Tier-4 v2 Math)

`openmodem` combina librerías maduras de `v_projects\lib` (`vcli`, `vnsga`, `vfilehash`) con operadores matemáticos cerrados en V puro. Consulta el diseño completo en [docs/ARCHITECTURE_TIER4.md](docs/ARCHITECTURE_TIER4.md).

- **Fase 1 (algoritmos maduros rescatados)**:
  - Cliente DNS RFC 1035 nativo sobre UDP IPv4/IPv6 (`A`, `AAAA`, `TXT`) sin depender del idioma de `nslookup`.
  - Síntesis de grafo de estados WebUI y provenance de tokens CSRF/AJAX (*SIoTFuzzer* / *DYNPRE* / *EAGLEYE*).
  - Medición dual-stack IPv6 y detección de proxies transparentes (*Czyz et al., NDSS*; *Pearce et al., USENIX Security*).
  - Análisis diferencial de respaldos binarios (entropía en ventana, `zlib`, `crc32`, firmas SquashFS/ZTE/Broadcom).
- **Fase 2 (operadores Tier-4 v2 Math)**:
  - Clasificador bayesiano *log-odds* con entropía posterior $H(F \mid E)$ y selector de siguiente sonda pasiva por **Expected Information Gain (EIG)**.
  - Matriz causal contrafactual DNS ($\Delta_{\text{filtro}}$ respecto a dominio control limpio `opendns.com`, testigo de proxy transparente, testigo de relay `gateway:53` y testigo de fuga IPv6).
  - Planificador **MDL-Pareto** sobre `vnsga.fast_non_dominated_sort` minimizando `(riesgo_fuga_residual, costo_disrupcion_MDL)`.
  - Prueba binomial de **avalancha de bits** ($z = \frac{k - n/2}{\sqrt{n/4}}$) para distinguir cambios en texto plano de bloques cifrados/checksums en respaldos.

---

## Uso rápido

Requiere **V 0.5+** y las librerías locales de `v_projects\lib` accesibles vía `~/.vmodules` (o `VMODULES`).

```sh
# 1. Modo 1-paso sin contraseña ni llamadas al ISP (audita, cierra fuga IPv6 o activa proxy DoH)
v run ./cmd/openmodem protect

# 2. Proteger TODA la casa (iPhones, Androids, Smart TVs) en 15 segundos vía servidor LAN
v run ./cmd/openmodem serve-kit --listen 0.0.0.0:8080

# 3. Generar kit offline (.mobileconfig Apple DoH, política Chrome/Edge DoH, scripts Windows)
v run ./cmd/openmodem bundle --out family_kit

# 4. Proxy DNS local sin contraseña del módem (DoH/UDP53 adaptativo + caché en memoria)
v run ./cmd/openmodem proxy --listen 127.0.0.1:5353 --mode auto

# 5. Auditar red actual (IPv4/IPv6, DoH cifrado, portal cautivo, fuga IPv6 y relay del módem)
v run ./cmd/openmodem check

# 6. Detectar módem (HTTP + UPnP/SSDP + Bayes/EIG) e inspeccionar firmware/respaldos in-memory
v run ./cmd/openmodem discover
v run ./cmd/openmodem ssdp
v run ./cmd/openmodem firmware scan mi_respaldo_o_firmware.bin

# 3. Inspeccionar campos DNS editables tras autenticar (contraseña por env o prompt interactivo)
$env:OPENMODEM_PASSWORD = "<tu_password>"
v run ./cmd/openmodem inspect --user admin

# 4. Simular aplicación de OpenDNS FamilyShield (--dry-run por defecto, no escribe nada)
v run ./cmd/openmodem apply --user admin

# 5. Aplicar cambios reales (con respaldo previo opcional)
v run ./cmd/openmodem apply --user admin --backup backups/pre_dns.bin --apply

# 6. Fallback inmediato en el sistema operativo (si el ISP bloquea DNS en el módem)
v run ./cmd/openmodem local-dns
# Con privilegios elevados para aplicar:
v run ./cmd/openmodem local-dns --apply

# 7. Captura LeanREA pasiva + blueprint declarativo de un módem nuevo
v run ./cmd/openmodem recon capture --out recon_output/mi_modem.json

# 8. Comparar 2 respaldos tras cambiar 1 ajuste inocuo (entropía, CRC32 y avalancha)
v run ./cmd/openmodem recon diff-backup respaldo_a.bin respaldo_b.bin
```

Todos los comandos aceptan `--json` para integración con scripts y pipelines.

---

## Documentación técnica

- [docs/ARCHITECTURE_TIER4.md](docs/ARCHITECTURE_TIER4.md) — Arquitectura moderna en dos fases (algoritmos de papers → Tier-4 v2 Math).
- [docs/SAGEMCOM_FAST3890V3.md](docs/SAGEMCOM_FAST3890V3.md) — Reporte de reconocimiento pasivo observado sobre el **Sagemcom F@ST 3890 V3 (izzi)**.
- [docs/MODEM_RESEARCH.md](docs/MODEM_RESEARCH.md) — Metodología y biblioteca curada de investigación de módems/ONTs (Huawei HG8012H, RTL960x, `bcm2-utils`, `cm-sdr`, Arris CM8200B, Hack Technicolor, respaldos ZTE/Nokia/Sagemcom, Hack GPON, PONwiki).
- [docs/ADDING_A_MODEM.md](docs/ADDING_A_MODEM.md) — Cómo agregar un nuevo driver de módem en 4 pasos.

---

## Pruebas (política de 0 temporales)

```powershell
$vtmp = Join-Path $env:TEMP ("openmodem_vtmp_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $vtmp | Out-Null
try {
  $env:VTMP = $vtmp
  v -cc tcc test ./modem
  v -check ./cmd/openmodem
} finally {
  Remove-Item -Recurse -Force $vtmp -ErrorAction SilentlyContinue
}
```

## Licencia

MIT — ver [LICENSE](LICENSE).
