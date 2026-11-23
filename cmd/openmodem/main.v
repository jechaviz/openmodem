module main

import json2
import modem
import os
import vcli

fn print_help() {
	println('OpenModem 0.3.0 — Protección DNS familiar universal (OpenDNS FamilyShield) + Forense de Firmware en Vlang')
	println('')
	println('Uso:')
	println('  openmodem <comando> [opciones]')
	println('')
	println('Comandos:')
	println('  protect [--apply] [--proxy]             Modo 1-paso a prueba de fallos (sin contraseña ni soporte ISP)')
	println('  bundle [--out DIR] [--profile ID]       Genera kit universal (.mobileconfig iOS/Mac, Chrome/Edge DoH, scripts)')
	println('  serve-kit [--listen 0.0.0.0:8080]       Servidor LAN 1-toque para proteger iPhones/Androids/TVs en casa')
	println('  proxy [--listen IP:PORT] [--mode auto]  Proxy DNS local (DoH/UDP53 + caché) sin contraseña del módem')
	println('  check [--profile ID] [--json]           Auditoría causal DNS dual-stack, DoH, portal cautivo y fuga IPv6')
	println('  discover [--gateway IP] [--json]        Detecta y clasifica el módem (HTTP + UPnP/SSDP + Bayes/EIG)')
	println('  ssdp [--gateway IP] [--json]            Descubrimiento pasivo UPnP IGD (rootDesc.xml)')
	println('  firmware scan <archivo> [--json]        Forense in-memory (uImage, SquashFS, Broadcom, ELF, CUSUM, TR-181)')
	println('  inspect [--gateway IP] [--driver ID]    Inspecciona DNS y editabilidad tras autenticar')
	println('  apply [--profile ID] [--apply]          Simula (--dry-run default) o aplica DNS en el módem')
	println('  local-dns [--iface NAME] [--apply]      Planifica o aplica FamilyShield en el SO local')
	println('  recon capture [--out FILE] [--json]     Captura LeanREA pasiva + blueprint de protocolo')
	println('  recon diff-backup <A> <B> [--json]      Analiza diferencias de 2 respaldos (entropía/CRC/avalancha)')
	println('  profiles | drivers                      Lista perfiles DNS o drivers registrados')
}

fn resolve_profile_from_flags(args []string) !modem.DnsProfile {
	custom_v4 := vcli.flag_values(args, '--dns4')
	custom_v6 := vcli.flag_values(args, '--dns6')
	if custom_v4.len > 0 || custom_v6.len > 0 {
		return modem.build_custom_profile(custom_v4, custom_v6, 'Custom DNS')
	}
	prof_id := vcli.flag_value_nonempty(args, '--profile', modem.default_profile_id)
	return modem.get_profile(prof_id)
}

fn read_password_secure(args []string) string {
	env_pw := os.getenv('OPENMODEM_PASSWORD')
	if env_pw != '' {
		return env_pw
	}
	flag_pw := vcli.flag_value(args, '--password', '')
	if flag_pw != '' {
		return flag_pw
	}
	return os.input('Contraseña del módem: ')
}

fn cmd_profiles(as_json bool) {
	profs := modem.builtin_profiles()
	if as_json {
		println(json2.encode(profs, prettify: true))
		return
	}
	println('=== Perfiles DNS disponibles ===')
	for p in profs {
		tag := if p.id == modem.default_profile_id { ' [DEFAULT]' } else { '' }
		println('- ${p.id}${tag}: ${p.name}')
		println('  IPv4 : ${p.ipv4.join(', ')}')
		println('  IPv6 : ${p.ipv6.join(', ')}')
		if p.doh_url != '' {
			println('  DoH  : ${p.doh_url} | DoT: ${p.dot_host}')
		}
		println('  Guía : ${p.guide_url}')
	}
}

fn cmd_drivers(as_json bool) {
	drvs := modem.list_drivers()
	if as_json {
		println(json2.encode(drvs, prettify: true))
		return
	}
	println('=== Drivers de módem registrados ===')
	for d in drvs {
		println('- ${d.id}: ${d.display_name}')
		println('  Modelos: ${d.supported_models.join(', ')}')
	}
}

fn cmd_check(args []string, as_json bool) ! {
	prof := resolve_profile_from_flags(args)!
	timeout_ms := vcli.flag_int(args, '--timeout-ms', 3000)
	report := modem.audit_dns(prof, none, timeout_ms)
	if as_json {
		println(json2.encode(report, prettify: true))
		return
	}
	println('=== OpenModem Audit (${report.profile_name}) ===')
	println('Interfaz       : ${report.network.iface} (${report.network.os_name})')
	println('Gateway IPv4   : ${report.network.gateway_ipv4} (MAC: ${report.network.gateway_mac})')
	println('Gateway IPv6   : ${report.network.gateway_ipv6}')
	println('Sufijo DNS/ISP : ${report.network.dns_suffix}')
	println('DNS IPv4 local : ${report.network.dns_ipv4.join(', ')}')
	println('DNS IPv6 local : ${report.network.dns_ipv6.join(', ')}')
	println('')
	println('--- Verificación Causal (Tier-4 v2) ---')
	println('Veredicto               : ${report.causal_matrix.verdict}')
	println('Directo IPv4 OK         : ${report.ipv4_direct_ok} (debug TXT anti-hijack: ${report.ipv4_debug_txt_valid})')
	println('Directo IPv6 OK         : ${report.ipv6_direct_ok}')
	println('DoH cifrado OK          : ${report.doh_direct_ok} (filtro adulto DoH: ${report.doh_adult_filter_ok})')
	println('Portal cautivo          : ${report.captive_portal.state} (HTTP ${report.captive_portal.http_status})')
	println('Transporte Tier-4 ópt.  : ${report.recommended_transport.selected_kind} -> ${report.recommended_transport.endpoint} (score=${report.recommended_transport.score})')
	println('Filtro adulto directo   : ${report.adult_filter_direct_ok} | Phishing directo: ${report.phishing_filter_direct_ok}')
	println('Δ filtro selectivo adul.: ${report.causal_matrix.delta_selective_adult_filter} (control opendns.com OK: ${report.causal_matrix.control_domain_ok})')
	println('Proxy transparente ISP  : ${report.causal_matrix.transparent_proxy_suspected}')
	println('Relay gateway:53 filtra : ${report.causal_matrix.gateway_relay_filtered} (verificado: ${report.causal_matrix.gateway_relay_checked})')
	println('Fuga DNS IPv6 detectada : ${report.ipv6_leak_detected}')
	if report.non_profile_ipv6_dns.len > 0 {
		println('  DNS IPv6 fuera perfil : ${report.non_profile_ipv6_dns.join(', ')}')
	}
	println('')
	println('--- Frente de Pareto (vnsga: riesgo de fuga vs disrupción MDL) ---')
	for opt in report.remediation_frontier {
		star := if opt.pareto_optimal { '[PARETO OPT]' } else { '[DOMINADA]  ' }
		println('  ${star} ${opt.title} (leak=${opt.residual_leak_risk}, cost=${opt.disruption_mdl_cost})')
	}
	println('')
	println('--- Recomendaciones ---')
	for r in report.recommendations {
		println('  * ${r}')
	}
}

fn cmd_discover(args []string, as_json bool) ! {
	snap := modem.discover_network()
	gw := vcli.flag_value_nonempty(args, '--gateway', snap.gateway_ipv4)
	if gw == '' {
		return error('No se detectó gateway IPv4. Especifica `--gateway <IP>`.')
	}
	timeout_ms := vcli.flag_int(args, '--timeout-ms', 4000)
	probe := modem.probe_gateway(gw, snap.gateway_mac, timeout_ms)
	fp := modem.classify_probe(probe)
	if as_json {
		println(json2.encode(fp, prettify: true))
		return
	}
	println('=== OpenModem Discover ===')
	println('Gateway    : ${fp.probe.url} (HTTP ${fp.probe.status_code}, alcanzable=${fp.probe.reachable})')
	println('Scope plan : ${fp.probe.scope_plan_summary}')
	println('MAC / OUI  : ${fp.probe.mac} (${fp.probe.oui_vendor})')
	println('Top driver : ${fp.top_driver} (soportado=${fp.supported})')
	println('Fabricante : ${fp.top_vendor} | Modelo: ${fp.top_model}')
	println('Posterior  : ${fp.confidence} | Entropía H(F|E): ${fp.bayesian.shannon_entropy_bits} bits')
	if fp.probe.chipset_hint != '' {
		println('Chipset    : ${fp.probe.chipset_hint}')
	}
	if fp.probe.has_local_ip_dns_ui || fp.probe.has_sagemcom_wan_dns_ui {
		println('Páginas DNS: local_ip_configuration=${fp.probe.has_local_ip_dns_ui}, sagemcom_network_ipv6=${fp.probe.has_sagemcom_wan_dns_ui}, backup=${fp.probe.has_backup_restore_ui}')
	}
	if fp.bayesian.next_best_probe != '' {
		println('Siguiente sonda EIG óptima: ${fp.bayesian.next_best_probe} (+${fp.bayesian.expected_info_gain_bits} bits)')
	}
}

fn resolve_driver_for_gateway(args []string) !(modem.ModemDriver, string) {
	snap := modem.discover_network()
	gw := vcli.flag_value_nonempty(args, '--gateway', snap.gateway_ipv4)
	if gw == '' {
		return error('No se detectó gateway IPv4. Especifica `--gateway <IP>`.')
	}
	timeout_ms := vcli.flag_int(args, '--timeout-ms', 10000)
	mut driver_id := vcli.flag_value(args, '--driver', '')
	mut scheme := vcli.flag_value(args, '--scheme', '')
	if driver_id == '' || scheme == '' {
		probe := modem.probe_gateway(gw, snap.gateway_mac, 4000)
		fp := modem.classify_probe(probe)
		if driver_id == '' {
			if !fp.supported {
				return error("Módem '${fp.top_model}' (${fp.top_driver}) aún no tiene driver automatizado. Ejecuta `openmodem recon capture` o `openmodem local-dns`.")
			}
			driver_id = fp.top_driver
		}
		if scheme == '' {
			scheme = probe.scheme
		}
	}
	drv := modem.create_driver(driver_id, gw, scheme, timeout_ms)!
	return drv, gw
}

fn cmd_inspect(args []string, as_json bool) ! {
	mut drv, _ := resolve_driver_for_gateway(args)!
	user := vcli.flag_value_nonempty(args, '--user', 'admin')
	pass := read_password_secure(args)
	drv.login(user, pass)!
	defer {
		drv.logout()
	}
	state := drv.inspect()!
	if as_json {
		println(json2.encode(state, prettify: true))
		return
	}
	println('=== OpenModem Inspect (${state.driver_id} @ ${state.gateway}) ===')
	println('Modelo         : ${state.vendor} ${state.model}')
	println('DNS IPv4 actual: ${state.current_dns_ipv4.join(', ')}')
	println('DNS IPv6 actual: ${state.current_dns_ipv6.join(', ')}')
	println('Editable IPv4  : ${state.dns_ipv4_editable} | Editable IPv6: ${state.dns_ipv6_editable}')
	for ep in state.endpoints {
		println('  Página ${ep.page}: action=${ep.action_url} fields=${ep.fields.len} v4_edit=${ep.dns_ipv4_editable} v6_edit=${ep.dns_ipv6_editable}')
	}
	for w in state.warnings {
		println('  [AVISO] ${w}')
	}
}

fn cmd_apply(args []string, as_json bool) ! {
	prof := resolve_profile_from_flags(args)!
	do_apply := vcli.has_flag(args, '--apply')
	backup_path := vcli.flag_value(args, '--backup', '')
	mut drv, _ := resolve_driver_for_gateway(args)!
	user := vcli.flag_value_nonempty(args, '--user', 'admin')
	pass := read_password_secure(args)
	drv.login(user, pass)!
	defer {
		drv.logout()
	}
	if backup_path != '' {
		saved := drv.backup_config(backup_path)!
		if !as_json {
			println('Respaldo guardado antes de modificar: ${saved}')
		}
	}
	res := drv.apply_dns(prof, !do_apply)!
	if as_json {
		println(json2.encode(res, prettify: true))
		return
	}
	println('=== OpenModem Apply (${res.profile_id} @ ${res.gateway}) ===')
	println('Modo dry-run : ${res.dry_run} | Aplicado: ${res.applied}')
	println('Mensaje      : ${res.message}')
	for req in res.planned_requests {
		println('  ${req.method} ${req.url} (${req.page}) -> ${json2.encode(req.config_info)}')
	}
}

fn cmd_local_dns(args []string, as_json bool) ! {
	prof := resolve_profile_from_flags(args)!
	iface := vcli.flag_value(args, '--iface', '')
	plan := modem.build_local_dns_plan(prof, iface, '')
	do_apply := vcli.has_flag(args, '--apply')
	if do_apply {
		results := modem.apply_local_dns_plan(plan)
		if as_json {
			println(json2.encode(results, prettify: true))
			return
		}
		for r in results {
			println('exit=${r.exit_code} cmd=${r.command}')
			if r.stderr != '' {
				println('  stderr: ${r.stderr}')
			}
		}
		return
	}
	if as_json {
		println(json2.encode(plan, prettify: true))
		return
	}
	println('=== OpenModem Local DNS Plan (${plan.os_name} / ${plan.iface}) ===')
	println('Perfil: ${plan.profile_id} | IPv4: ${plan.ipv4.join(', ')} | IPv6: ${plan.ipv6.join(', ')}')
	println('Comandos (ejecuta con --apply en terminal elevada o cópialos):')
	for line in plan.shell_preview {
		println('  ${line}')
	}
	println('Reversión:')
	for line in plan.rollback_commands {
		println('  ${line}')
	}
}

fn cmd_recon(args []string, as_json bool) ! {
	sub := vcli.arg_or(args, 1, '')
	if sub == 'capture' {
		gw := vcli.flag_value(args, '--gateway', '')
		out := vcli.flag_value(args, '--out', '')
		tm := vcli.flag_int(args, '--timeout-ms', 4000)
		rep := modem.capture_modem_recon(gw, out, tm)!
		if as_json || out == '' {
			println(json2.encode(rep, prettify: true))
		} else {
			println('Captura LeanREA guardada en: ${out}')
		}
		return
	}
	if sub == 'diff-backup' {
		pos := vcli.positional_args_after_flags(args, 2, ['--json'])
		if pos.len < 2 {
			return error('Uso: openmodem recon diff-backup <respaldo_A> <respaldo_B> [--json]')
		}
		diff := modem.diff_backup_files(pos[0], pos[1])!
		if as_json {
			println(json2.encode(diff, prettify: true))
			return
		}
		println('=== OpenModem Backup Diff ===')
		println('A: ${diff.file_a.path} (${diff.file_a.size_bytes}B, H=${diff.file_a.overall_entropy}, ${diff.file_a.classification})')
		println('B: ${diff.file_b.path} (${diff.file_b.size_bytes}B, H=${diff.file_b.overall_entropy}, ${diff.file_b.classification})')
		println('Delta tamaño : ${diff.size_delta} bytes')
		println('Regiones     : ${diff.changed_regions.len}')
		for r in diff.changed_regions {
			println('  ${r.start_hex}..${r.end_hex} (${r.length}B): flips=${r.avalanche.bit_flip_ratio} z=${r.avalanche.binomial_z_score} [${r.avalanche.classification}]')
		}
		for c in diff.checksum_candidates {
			println('  Checksum detectado: ${c.algorithm} = ${c.value_hex}')
		}
		for n in diff.notes {
			println('  * ${n}')
		}
		return
	}
	return error('Subcomando recon desconocido. Usa `recon capture` o `recon diff-backup <A> <B>`.')
}

fn cmd_protect(args []string, as_json bool) ! {
	prof := resolve_profile_from_flags(args)!
	timeout_ms := vcli.flag_int(args, '--timeout-ms', 3000)
	do_apply := vcli.has_flag(args, '--apply')
	use_proxy := vcli.has_flag(args, '--proxy')

	report := modem.audit_dns(prof, none, timeout_ms)
	if report.fully_protected {
		if as_json {
			println(json2.encode(report, prettify: true))
		} else {
			println('[OK] Red ya protegida dual-stack con ${prof.name} (veredicto=${report.causal_matrix.verdict}).')
		}
		return
	}
	if report.captive_portal.state == 'captive_portal_required' {
		println('[PORTAL CAUTIVO] Completa primero el inicio de sesión Wi-Fi (${report.captive_portal.portal_url}) y vuelve a ejecutar `openmodem protect`.')
		return
	}
	if use_proxy || report.causal_matrix.transparent_proxy_suspected {
		mode := if report.causal_matrix.transparent_proxy_suspected { 'doh' } else { 'auto' }
		listen := vcli.flag_value_nonempty(args, '--listen', '127.0.0.1:5353')
		max_req := vcli.flag_int(args, '--max-requests', 0)
		println('[AUTO] Activando proxy DNS cifrado (${mode}) para evadir restricciones del módem/ISP sin contraseñas...')
		_ = modem.run_local_dns_proxy(listen, prof, mode, max_req, timeout_ms, as_json)!
		return
	}
	plan := modem.build_local_dns_plan(prof, vcli.flag_value(args, '--iface', ''), '')
	if do_apply {
		results := modem.apply_local_dns_plan(plan)
		if as_json {
			println(json2.encode(results, prettify: true))
			return
		}
		for r in results {
			println('exit=${r.exit_code} cmd=${r.command}')
		}
		after := modem.audit_dns(prof, none, timeout_ms)
		println('Verificación post-aplicación: ${after.causal_matrix.verdict} (fuga IPv6=${after.ipv6_leak_detected})')
		return
	}
	if as_json {
		println(json2.encode(plan, prettify: true))
		return
	}
	println('=== OpenModem Protect (Modo 1-paso sin contraseña ni soporte ISP) ===')
	println('Estado actual   : ${report.causal_matrix.verdict} | DoH OK: ${report.doh_direct_ok} | Portal cautivo: ${report.captive_portal.state}')
	println('Transporte ópt. : ${report.recommended_transport.selected_kind} -> ${report.recommended_transport.endpoint}')
	println('Acción recomendada inmediata (0 contraseñas, cierra fuga IPv6):')
	println('  Opción A (SO dual-stack): openmodem protect --apply')
	println('  Opción B (Proxy DoH)    : openmodem protect --proxy --listen 127.0.0.1:5353')
	println('  Reversión instantánea   : ${plan.rollback_commands.join('; ')}')
}

fn cmd_proxy(args []string, as_json bool) ! {
	prof := resolve_profile_from_flags(args)!
	listen := vcli.flag_value_nonempty(args, '--listen', '127.0.0.1:5353')
	mode := vcli.flag_value_nonempty(args, '--mode', 'auto')
	max_req := vcli.flag_int(args, '--max-requests', 0)
	timeout_ms := vcli.flag_int(args, '--timeout-ms', 3500)
	stats := modem.run_local_dns_proxy(listen, prof, mode, max_req, timeout_ms, as_json)!
	if as_json {
		println(json2.encode(stats, prettify: true))
	} else {
		println('Proxy cerrado: atendidas=${stats.requests_handled} cache_hits=${stats.cache_hits} cache_misses=${stats.cache_misses}')
	}
}

fn cmd_bundle(args []string, as_json bool) ! {
	prof := resolve_profile_from_flags(args)!
	out_dir := vcli.flag_value_nonempty(args, '--out', 'family_kit')
	rec := modem.write_household_bundle(prof, out_dir)!
	if as_json {
		println(json2.encode(rec, prettify: true))
		return
	}
	println('=== OpenModem Household Kit generado en ${rec.out_dir} ===')
	for f in rec.files {
		println('  + ${f}')
	}
}

fn cmd_serve_kit(args []string) ! {
	prof := resolve_profile_from_flags(args)!
	listen := vcli.flag_value_nonempty(args, '--listen', '0.0.0.0:8080')
	max_hits := vcli.flag_int(args, '--max-hits', 0)
	_ = modem.serve_household_kit(listen, prof, max_hits, false)!
}

fn cmd_ssdp(args []string, as_json bool) ! {
	snap := modem.discover_network()
	gw := vcli.flag_value_nonempty(args, '--gateway', snap.gateway_ipv4)
	tm := vcli.flag_int(args, '--timeout-ms', 1800)
	rep := modem.discover_upnp_igd(gw, tm)
	if as_json {
		println(json2.encode(rep, prettify: true))
		return
	}
	println('=== OpenModem SSDP / UPnP IGD (${rep.gateway}) ===')
	println('Respuestas crudas: ${rep.raw_hits} | Dispositivos: ${rep.devices.len} (${rep.elapsed_ms} ms)')
	for dev in rep.devices {
		println('  - ${dev.manufacturer} ${dev.model_name} ${dev.model_number} (${dev.location})')
		println('    Server: ${dev.server} | Servicios: ${dev.services.len}')
	}
}

fn cmd_firmware(args []string, as_json bool) ! {
	sub := vcli.arg_or(args, 1, '')
	if sub != 'scan' {
		return error('Uso: openmodem firmware scan <archivo> [--json]')
	}
	pos := vcli.positional_args_after_flags(args, 2, ['--json'])
	if pos.len < 1 {
		return error('Especifica el archivo de firmware o respaldo a analizar.')
	}
	rep := modem.analyze_firmware_file(pos[0])!
	if as_json {
		println(json2.encode(rep, prettify: true))
		return
	}
	println('=== OpenModem Firmware Forensics (${rep.path}) ===')
	println('Tamaño: ${rep.size_bytes}B | Entropía global: ${rep.overall_entropy} bits/B | zlib inflados: ${rep.zlib_decompressed}')
	if rep.platform_hints.len > 0 {
		println('Plataforma : ${rep.platform_hints.join(', ')}')
	}
	println('Contenedores (${rep.containers.len}):')
	for c in rep.containers {
		println('  ${c.offset_hex} [${c.kind}] ${c.details}')
	}
	println('Segmentos CUSUM (${rep.entropy_segments.len}):')
	for s in rep.entropy_segments {
		println('  ${s.start_hex}..${s.end_hex} (${s.length}B) H=${s.mean_entropy} [${s.classification}]')
	}
	if rep.dns_model_keys.len > 0 {
		println('Claves DNS/TR-181 detectadas: ${rep.dns_model_keys.join(', ')}')
	}
	for n in rep.notes {
		println('  * ${n}')
	}
}

fn main() {
	args := if os.args.len > 1 { os.args[1..] } else { []string{} }
	cmd := vcli.command_or(args, 'help').to_lower()
	as_json := vcli.has_flag(args, '--json')

	if cmd in ['help', '-h', '--help'] {
		print_help()
		return
	}

	match cmd {
		'profiles' {
			cmd_profiles(as_json)
		}
		'drivers' {
			cmd_drivers(as_json)
		}
		'protect' {
			cmd_protect(args, as_json) or {
				eprintln('error: ${err.msg()}')
				exit(1)
			}
		}
		'bundle' {
			cmd_bundle(args, as_json) or {
				eprintln('error: ${err.msg()}')
				exit(1)
			}
		}
		'serve-kit' {
			cmd_serve_kit(args) or {
				eprintln('error: ${err.msg()}')
				exit(1)
			}
		}
		'ssdp' {
			cmd_ssdp(args, as_json) or {
				eprintln('error: ${err.msg()}')
				exit(1)
			}
		}
		'firmware' {
			cmd_firmware(args, as_json) or {
				eprintln('error: ${err.msg()}')
				exit(1)
			}
		}
		'check', 'verify' {
			cmd_check(args, as_json) or {
				eprintln('error: ${err.msg()}')
				exit(1)
			}
		}
		'proxy' {
			cmd_proxy(args, as_json) or {
				eprintln('error: ${err.msg()}')
				exit(1)
			}
		}
		'discover', 'fingerprint' {
			cmd_discover(args, as_json) or {
				eprintln('error: ${err.msg()}')
				exit(1)
			}
		}
		'inspect' {
			cmd_inspect(args, as_json) or {
				eprintln('error: ${err.msg()}')
				exit(1)
			}
		}
		'apply' {
			cmd_apply(args, as_json) or {
				eprintln('error: ${err.msg()}')
				exit(1)
			}
		}
		'local-dns' {
			cmd_local_dns(args, as_json) or {
				eprintln('error: ${err.msg()}')
				exit(1)
			}
		}
		'recon' {
			cmd_recon(args, as_json) or {
				eprintln('error: ${err.msg()}')
				exit(1)
			}
		}
		else {
			eprintln("Comando desconocido: '${cmd}'. Ejecuta `openmodem help`.")
			exit(2)
		}
	}
}
