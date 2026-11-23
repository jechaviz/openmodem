# Arquitectura Moderna de OpenModem (Fase 1: Papers y Librerías Maduras → Fase 2: Tier-4 v2 Math)

## 1. Diagnóstico del enfoque tradicional

Las utilidades convencionales para cambiar DNS en módems domésticos suelen implementarse como scripts frágiles acoplados a un solo modelo. Eso introduce 4 puntos ciegos estructurales:

1. **Acoplamiento ciego al HTML**: una actualización menor del operador rompe selectores o ignora tokens CSRF encadenados (`PHPSESSID` + OWASP CSRFP + `X-Csrf-Token`).
2. **Fuga dual-stack IPv6**: cambiar DNS IPv4 en LAN DHCP deja intactos los servidores DNS IPv6 anunciados por RA/DHCPv6, provocando un bypass silencioso del filtrado familiar.
3. **Intercepción transparente del ISP**: asumir que responder en puerto 53 implica llegar al resolvedor elegido, sin verificar identidad real del servidor remoto (`TXT debug.opendns.com`) ni distinguir un bloqueo selectivo de un fallo total o wildcard DNS.
4. **Investigación manual de respaldos binarios**: inspeccionar archivos `config.bin` sin métricas formales de entropía, avalancha de bits o verificación automática de checksums.

---

## 2. Fase 1 — Rescate y adaptación en Vlang de algoritmos maduros

Reutilizando módulos ya probados en `v_projects\lib` (`vcli`, `vnsga`, `vfilehash`):

| Subsistema en `openmodem` | Algoritmo maduro / Literatura de referencia | Librería / Módulo en V |
| --- | --- | --- |
| **Auditoría DNS dual-stack y anti-hijack** | *Don't Forget to Lock the Back Door!* (Czyz et al., **NDSS**); *Mind the IP Gap* (**USENIX**); *Global Measurement of DNS Manipulation* (Pearce et al., **USENIX Security**) | `modem/dns_wire.v` + `modem/network.v` |
| **Síntesis de protocolo WebUI con estado** | *SIoTFuzzer* (Stateful Message Generation); *DYNPRE* (**NDSS**); *EAGLEYE* (**NDSS**); *Active Automata Learning* ($L^*$/TTT) | `modem/protocol_graph.v` + `modem/driver_sagemcom.v` |
| **Control de alcance de descubrimiento** | Planificación pasiva acotada (planned-not-executed) | `modem/fingerprint.v` |
| **Análisis diferencial de respaldos** | Metodología `bcm2-utils`, `zte-config-utility`, `nokia-router-cfg-tool`, `binwalk`/`unblob` | `modem/recon.v` + `vfilehash` + `hash.crc32` + `compress.zlib` |

---

## 3. Fase 2 — Evolución a Operadores **Tier-4 v2 Math** (`modem/tier4_math.v`)

Inspirado en el paradigma de `nomos`, `voptuna`, `ex5kit` y `vtrade/rcp/tier4.v`, las heurísticas ad-hoc se reemplazan por operadores matemáticos acotados, deterministas y verificables:

### 3.1 Clasificación Bayesiana *Log-Odds* + Sondeo Activo por EIG

Cada familia de módem $F_k$ posee un prior $P(F_k)$ y pesos de razón de verosimilitud logarítmica $\ell_{k,j}$ sobre evidencias independientes (cabeceras HTTP, esquema CSRF, tokens DOM/JS, OUI MAC, diccionarios estáticos). La probabilidad posterior exacta se calcula mediante *log-sum-exp*:

$$P(F_k \mid E) = \mathrm{softmax}\!\left(\log P(F_k) + \sum_{j \in E} \ell_{k,j}\right)$$

Si la entropía posterior de Shannon $H(F \mid E) > 0.25\text{ bits}$, el planificador selecciona la siguiente sonda pasiva $q^*$ que maximiza la **Ganancia de Información Esperada (EIG)**:

$$q^* = \arg\max_q \Big[\, H(F \mid E) - \mathbb{E}_{y \sim P(q \mid E)}\big[H(F \mid E, q=y)\big] \,\Big]$$

Esto elimina escaneos ciegos: por ejemplo, `/language/lang.js` solo se solicita cuando la evidencia inicial ya indica una WebUI RDK-B.

### 3.2 Matriz Causal Contrafactual DNS (`evaluate_causal_dns_matrix`)

En lugar de comprobar un solo dominio, `openmodem check` evalúa un contraste causal sobre:
- **Dominio control limpio** (`opendns.com`): descarta falsos positivos por caída de red o bloqueo wildcard.
- **Dominios de prueba OpenDNS FamilyShield**: `exampleadultsite.com` (adultos → `146.112.61.106`) e `internetbadguys.com` (phishing → `146.112.61.108`).
- **Efecto selectivo causal**:
  $$\Delta_{\text{adult}} = \mathbb{I}[\text{block}(\text{adult})] - \mathbb{I}[\text{block}(\text{control})]$$
- **Testigo anti-secuestro UDP/53**: consulta `TXT debug.opendns.com` directo a `208.67.222.123`. Si UDP/53 responde pero no devuelve identidad `server ...`, emite `ISP_TRANSPARENT_DNS_PROXY_DETECTED`.
- **Testigo de relay local (`gateway:53`)** y **testigo de fuga IPv6**: aisla si el bypass ocurre en el módem o en los anuncios IPv6 del ISP.

### 3.3 Optimizador **MDL-Pareto** sobre `vnsga.fast_non_dominated_sort`

Ante cualquier estado de red/módem (DNS editable, bloqueado por ISP, fuga IPv6 o proxy transparente), `compute_pareto_remediation` construye el espacio biobjetivo:

$$\min_{\mathcal{P}} \Big(\; R_{\text{fuga}}(\mathcal{P}),\;\; C_{\text{MDL}}(\mathcal{P}) \;\Big)$$

y aplica **`vnsga.fast_non_dominated_sort`** para extraer el frente de Pareto exacto (`pareto_rank == 0`), podando estrategias dominadas (por ejemplo, cambiar solo IPv4 cuando hay fuga IPv6 activa o aplicar fallback por dispositivo cuando el módem permite dual-stack).

### 3.4 Segmentador Teórico-Informacional y Prueba Binomial de Avalancha

En `recon diff-backup`:
- Calcula la **entropía de Shannon** exacta $H(X) = -\sum_{b=0}^{255} p(b)\log_2 p(b)$ con tabla fija en pila `[256]u32` (0 asignaciones dinámicas).
- Para cada intervalo mutado $[a, b]$ entre dos respaldos, cuenta bits cambiados $k$ con `math.bits.ones_count_8` y evalúa el estadístico binomial bajo $H_0: p = 0.5$ (efecto avalancha criptográfico):

$$z = \frac{k - \frac{n}{2}}{\sqrt{\frac{n}{4}}}$$

Si $n \ge 64\text{ bits}$, $0.35 \le k/n \le 0.65$ y $|z| \le 3.5$, la región se clasifica automáticamente como `crypto_avalanche_or_checksum`, diferenciándola matemáticamente de ediciones en texto plano o estructuras binarias dispersas.
