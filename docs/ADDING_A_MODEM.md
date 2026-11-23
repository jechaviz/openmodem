# Cómo agregar soporte para un nuevo módem en OpenModem

`openmodem` está diseñado para soportar cualquier módem o router en 4 pasos reproducibles y verificables.

## Paso 1 — Captura pasiva LeanREA

Conéctate a la red del módem y ejecuta:

```sh
v run ./cmd/openmodem recon capture --out recon_output/mi_modem.json
```

Esto captura cabeceras HTTP, cookies, tokens CSRF, formularios, scripts estáticos y genera un `ModemBlueprint` sin escribir nada en el módem ni guardar contraseñas.

## Paso 2 — Agregar pesos bayesianos de firma

1. En `modem/tier4_math.v`, agrega o ajusta la hipótesis `BayesianHypothesis` con sus características observables y pesos *log-odds* (y si aplica, una sonda pasiva en `passive_probe_likelihoods()`).
2. En `modem/fingerprint.v`, extrae las características correspondientes dentro de `extract_evidence_features()`.

## Paso 3 — Implementar la interfaz `ModemDriver`

Crea `modem/driver_<familia>.v` (manteniendo el archivo en `<= 600` líneas) implementando `ModemDriver`:

```v
pub interface ModemDriver {
	driver_id() string
mut:
	login(username string, password string) !
	inspect() !ModemState
	apply_dns(profile DnsProfile, dry_run bool) !DnsApplyResult
	backup_config(output_path string) !string
	logout()
}
```

Reglas obligatorias para todo driver:
- **Nunca hardcodear credenciales**.
- **`dry_run: true` por defecto**: debe devolver los `PlannedRequest` exactos sin mutar el módem.
- **Preservar campos existentes**: al actualizar DNS, conservar IP de gateway, máscara, rango DHCP y tiempo de concesión.
- **Reportar IPv4 e IPv6 por separado** para que el planificador Pareto (`vnsga`) detecte fugas IPv6 si el firmware bloquea DNS IPv6.

Registra el driver en `modem/driver_base.v` (`list_drivers()` y `create_driver()`).

## Paso 4 — Pruebas unitarias offline + verificación real

1. Agrega fixtures HTML/JSON sanitizados (sin credenciales ni MACs/seriales sensibles) en `modem/*_test.v`.
2. Ejecuta `v -cc tcc test ./modem` y `v -check ./cmd/openmodem` con limpieza de `VTMP` (política de 0 temporales).
3. Comprueba el resultado final en la red real con `openmodem check` hasta obtener veredicto `PROTECTED_DUAL_STACK_VERIFIED`.
