# Reporte de Reconocimiento: Sagemcom F@ST 3890 V3 (izzi)

Este documento registra la evidencia técnica separando estrictamente lo **observado directamente** (pasivo, sin evadir controles de acceso) de lo **pendiente de verificación tras autenticación legítima** (metodología LeanREA + SID).

---

## 1. Hechos observados directamente (`http://192.168.0.1/`)

| Propiedad | Valor observado | Evidencia |
| --- | --- | --- |
| **Gateway IPv4** | `192.168.0.1` | `ipconfig /all` + ARP |
| **Gateway IPv6 (link-local)** | `fe80::9e24:72ff:fe66:ac5c` | `ipconfig /all` |
| **MAC / OUI** | `9c:24:72:66:ac:5c` (`9c:24:72` → Sagemcom Broadband SAS) | `arp -a 192.168.0.1` |
| **ISP / Sufijo DNS** | `izzigo.tv` (izzi México, prefijo IPv6 `2001:1260::/32`) | `ipconfig /all` |
| **Fabricante y modelo** | **Sagemcom `FAST3890V3`** | `/language/lang.js` (`["FAST3890V3", "FAST3890V3"]`), `logo_sagemcom.png` |
| **Chipset / Plataforma** | **Broadcom DOCSIS** con WebUI **RDK-B PHP** (`Copyright 2016 RDK Management`) | `/language/lang.js` (`Broadcom`), `/cmn/js/comcast.js`, `/cmn/js/utilityFunctions.js` |
| **Transporte WebUI** | HTTP puerto 80 (`Server: Broadband Router Server`), HTTPS 443 cerrado | `curl -skI` |
| **Cookies y CSRF** | `PHPSESSID`, `csrfp_token` (`X-CSRF-Protection: OWASP CSRFP 1.0.0`, `/CSRF-Protector-PHP/js/csrfprotector.js`) + `HEAD /actionHandler/ajax_at_a_glance.php` → cabecera `X-Csrf-Token` | Cabeceras HTTP y HTML de `index.php` |
| **Autenticación WebUI** | `POST /check.php` con `username`, `password = base64encode(utf16to8(password))` y `csrfp_token` | `index.php` (`function f()`) + `/cmn/js/base64.js` |
| **Páginas DNS mapeadas** | `local_ip_configuration.php` (LAN DHCP + `Primary/Secondary DNS Server (IPv4)` + IPv6 LAN assignment) y `sagemcom_network.php` (`Primary/Secondary DNS Server (IPv4)` y `(IPv6)` + botón `Apply`) | `/language/lang.js` y `/language/spanish_string.js` (`Dns_SaveTitle`, `Dns_SaveContent`) |
| **Páginas de respaldo** | `backup_restore.php`, `at_saving.php`, `at_downloading.php` | `/language/lang.js` |

---

## 2. Auditoría DNS observada en la red local (izzi)

1. **OpenDNS FamilyShield IPv4 (`208.67.222.123`)**: alcanzable directamente sin secuestro UDP/53 del ISP.
   - `exampleadultsite.com` → `146.112.61.106` (bloqueo adulto activo).
   - `internetbadguys.com` → `146.112.61.108` (bloqueo phishing activo).
2. **OpenDNS FamilyShield IPv6 (`2620:119:35::123`)**: alcanzable directamente por IPv6 nativo.
   - `exampleadultsite.com` → `::ffff:146.112.61.106`.
3. **Fuga IPv6 actual detectada**:
   - Actualmente el adaptador Wi-Fi recibe DNS IPv6 `2001:1278::38` (izzi) y `2001:4860:4860::8888` (Google) además de `192.168.0.1` en IPv4.
   - **Implicación crítica**: si únicamente se modifica DNS IPv4 en el módem sin actualizar o deshabilitar el DNS IPv6 anunciado a la LAN, los clientes dual-stack seguirán resolviendo por IPv6 sin filtrado FamilyShield.

---

## 3. Pendiente de verificación tras autenticación del propietario

Con tus propias credenciales del módem (etiqueta física o contraseña configurada), ejecuta:

```powershell
$env:OPENMODEM_PASSWORD = "<tu_password>"
v run ./cmd/openmodem inspect --user admin
```

Esto verificará automáticamente (sin modificar nada):
1. Si en esta revisión específica del firmware de izzi los campos `Primary/Secondary DNS Server (IPv4)` y `(IPv6)` en `local_ip_configuration.php` y `sagemcom_network.php` son **editables** o están **bloqueados en solo lectura** para el usuario `admin`.
2. La URL exacta del `actionHandler/ajaxSet_*.php` y las claves JSON de `configInfo`.
3. El **frente de Pareto óptimo** (`vnsga`) según la editabilidad real observada.

Si el firmware permite edición, valida primero el plan sin escribir:

```powershell
v run ./cmd/openmodem apply --user admin
```

Y cuando estés conforme, aplica con respaldo previo:

```powershell
v run ./cmd/openmodem apply --user admin --backup backups/fast3890v3_pre.bin --apply
```

Posteriormente renueva DHCP y verifica cero fugas dual-stack con:

```powershell
v run ./cmd/openmodem check
```
