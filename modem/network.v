module modem

import json2
import os
import regex

pub struct NetworkSnapshot {
pub mut:
	os_name      string
	iface        string
	local_ipv4   string
	gateway_ipv4 string
	gateway_ipv6 string
	gateway_mac  string
	dns_suffix   string
	dns_ipv4     []string
	dns_ipv6     []string
}

struct WinNetPayload {
	iface        string
	local_ipv4   string
	gateway_ipv4 string
	gateway_ipv6 string
	dns_suffix   string
	dns_ipv4     []string
	dns_ipv6     []string
}

pub struct DnsAuditReport {
pub:
	profile_id                string
	profile_name              string
	network                   NetworkSnapshot
	ipv4_direct_ok            bool
	ipv4_debug_txt_valid      bool
	ipv6_direct_ok            bool
	doh_direct_ok             bool
	doh_adult_filter_ok       bool
	adult_filter_direct_ok    bool
	phishing_filter_direct_ok bool
	system_protected_adult    bool
	system_protected_phishing bool
	ipv6_leak_detected        bool
	fully_protected           bool
	captive_portal            CaptivePortalStatus
	recommended_transport     TransportSelection
	system_control_ips        []string
	system_adult_ips          []string
	system_phishing_ips       []string
	gateway_adult_ips         []string
	non_profile_ipv4_dns      []string
	non_profile_ipv6_dns      []string
	causal_matrix             CausalDnsMatrix
	remediation_frontier      []RemediationOption
	probes                    []DnsQueryResult
	recommendations           []string
}

fn shell_quote_arg(arg string) string {
	if arg == '' {
		return '""'
	}
	if !arg.contains(' ') && !arg.contains('"') && !arg.contains('\t') {
		return arg
	}
	return '"' + arg.replace('"', '\\"') + '"'
}

fn shell_join_args(args []string) string {
	mut parts := []string{cap: args.len}
	for a in args {
		parts << shell_quote_arg(a)
	}
	return parts.join(' ')
}

fn run_capture(args []string) string {
	res := os.exec(args)
	return res.output
}

fn clean_ip_token(raw string) string {
	s := raw.trim_space().all_before('%').all_before('(').trim_space()
	if s == '' {
		return ''
	}
	if is_valid_ipv4(s) || is_valid_ipv6(s) {
		return s
	}
	return ''
}

fn lookup_mac_arp(gateway_ipv4 string) string {
	if gateway_ipv4 == '' {
		return ''
	}
	out := $if windows {
		run_capture(['arp', '-a', gateway_ipv4])
	} $else {
		run_capture(['arp', '-n', gateway_ipv4])
	}
	mut re := regex.regex_opt(r'([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}') or { return '' }
	start, end := re.find(out)
	if start >= 0 && end > start {
		return out[start..end].replace('-', ':').to_lower()
	}
	return ''
}

fn discover_windows() NetworkSnapshot {
	mut snap := NetworkSnapshot{
		os_name: 'Windows'
	}
	ps := r"$cfg = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -ne $null } | Select-Object -First 1; if (-not $cfg) { '{}' } else { $v4dns = @((Get-DnsClientServerAddress -InterfaceIndex $cfg.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses); $v6dns = @((Get-DnsClientServerAddress -InterfaceIndex $cfg.InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses); $suffix = (Get-DnsClient -InterfaceIndex $cfg.InterfaceIndex -ErrorAction SilentlyContinue).ConnectionSpecificSuffix; [PSCustomObject]@{ iface = [string]$cfg.InterfaceAlias; local_ipv4 = [string](($cfg.IPv4Address | Select-Object -First 1).IPAddress); gateway_ipv4 = [string](($cfg.IPv4DefaultGateway | Select-Object -First 1).NextHop); gateway_ipv6 = [string](($cfg.IPv6DefaultGateway | Select-Object -First 1).NextHop); dns_suffix = [string]$suffix; dns_ipv4 = $v4dns; dns_ipv6 = $v6dns } | ConvertTo-Json -Compress }"
	out := run_capture(['powershell', '-NoProfile', '-Command', ps]).trim_space()
	if out.starts_with('{') {
		parsed := json2.decode[WinNetPayload](out) or { WinNetPayload{} }
		snap.iface = parsed.iface
		snap.local_ipv4 = clean_ip_token(parsed.local_ipv4)
		snap.gateway_ipv4 = clean_ip_token(parsed.gateway_ipv4)
		snap.gateway_ipv6 = clean_ip_token(parsed.gateway_ipv6)
		snap.dns_suffix = parsed.dns_suffix
		for addr in parsed.dns_ipv4 {
			c := clean_ip_token(addr)
			if c != '' && c !in snap.dns_ipv4 {
				snap.dns_ipv4 << c
			}
		}
		for addr in parsed.dns_ipv6 {
			c := clean_ip_token(addr)
			if c != '' && c !in snap.dns_ipv6 {
				snap.dns_ipv6 << c
			}
		}
	}
	snap.gateway_mac = lookup_mac_arp(snap.gateway_ipv4)
	return snap
}

fn discover_unix() NetworkSnapshot {
	mut snap := NetworkSnapshot{
		os_name: os.user_os()
	}
	if os.user_os() == 'linux' {
		route := run_capture(['ip', 'route', 'show', 'default'])
		parts := route.fields()
		for i := 0; i < parts.len - 1; i++ {
			if parts[i] == 'via' && snap.gateway_ipv4 == '' {
				snap.gateway_ipv4 = clean_ip_token(parts[i + 1])
			} else if parts[i] == 'dev' && snap.iface == '' {
				snap.iface = parts[i + 1]
			}
		}
		route6 := run_capture(['ip', '-6', 'route', 'show', 'default'])
		p6 := route6.fields()
		for i := 0; i < p6.len - 1; i++ {
			if p6[i] == 'via' {
				snap.gateway_ipv6 = clean_ip_token(p6[i + 1])
				break
			}
		}
	} else {
		route := run_capture(['route', '-n', 'get', 'default'])
		for line in route.split_into_lines() {
			t := line.trim_space()
			if t.starts_with('gateway:') {
				snap.gateway_ipv4 = clean_ip_token(t.all_after(':'))
			} else if t.starts_with('interface:') {
				snap.iface = t.all_after(':').trim_space()
			}
		}
	}

	resolv := os.read_file('/etc/resolv.conf') or { '' }
	for line in resolv.split_into_lines() {
		t := line.trim_space()
		if t.starts_with('nameserver ') {
			addr := clean_ip_token(t.all_after('nameserver'))
			if addr == '' {
				continue
			}
			if is_valid_ipv4(addr) && addr !in snap.dns_ipv4 {
				snap.dns_ipv4 << addr
			} else if is_valid_ipv6(addr) && addr !in snap.dns_ipv6 {
				snap.dns_ipv6 << addr
			}
		} else if (t.starts_with('search ') || t.starts_with('domain ')) && snap.dns_suffix == '' {
			fields := t.fields()
			if fields.len >= 2 {
				snap.dns_suffix = fields[1]
			}
		}
	}
	snap.gateway_mac = lookup_mac_arp(snap.gateway_ipv4)
	return snap
}

pub fn discover_network() NetworkSnapshot {
	$if windows {
		return discover_windows()
	} $else {
		return discover_unix()
	}
}

pub fn is_block_hit(ips []string, block_ips []string) bool {
	mut lower_blocks := []string{cap: block_ips.len}
	for b in block_ips {
		lower_blocks << b.to_lower()
	}
	for addr in ips {
		low := addr.to_lower()
		if low in lower_blocks {
			return true
		}
		if low.starts_with('::ffff:') && low[7..] in lower_blocks {
			return true
		}
	}
	return false
}

pub fn audit_dns(profile DnsProfile, snap_opt ?NetworkSnapshot, timeout_ms int) DnsAuditReport {
	snap := snap_opt or { discover_network() }
	mut probes := []DnsQueryResult{}

	mut ipv4_direct_ok := false
	mut ipv4_debug_valid := false
	mut ipv6_direct_ok := false
	mut doh_direct_ok := false
	mut doh_adult_ok := false
	mut adult_direct_ok := false
	mut phishing_direct_ok := false

	mut ctrl := new_transport_controller(profile)

	if profile.ipv4.len > 0 {
		srv4 := profile.ipv4[0]
		p4_ip := query_dns(srv4, 'myip.opendns.com', dns_qtype_a, timeout_ms)
		probes << p4_ip
		ipv4_direct_ok = p4_ip.ok && p4_ip.answers.len > 0
		ctrl.record_outcome(.udp_ipv4, ipv4_direct_ok, p4_ip.latency_ms)

		// Anti-hijack TXT falsification probe (Pearce et al., USENIX)
		p4_dbg := query_dns(srv4, 'debug.opendns.com', dns_qtype_txt, timeout_ms)
		probes << p4_dbg
		if profile.id.starts_with('opendns') {
			for txt in p4_dbg.answers {
				if txt.to_lower().contains('server ') || txt.to_lower().contains('opendns') {
					ipv4_debug_valid = true
					break
				}
			}
		} else {
			ipv4_debug_valid = ipv4_direct_ok
		}
		if ipv4_direct_ok && !ipv4_debug_valid {
			ctrl.mark_hijacked(.udp_ipv4)
		}

		for td in profile.test_domains {
			res := query_dns(srv4, td.domain, dns_qtype_a, timeout_ms)
			probes << res
			if td.category == 'adult' && res.ok && is_block_hit(res.answers, profile.block_ips) {
				adult_direct_ok = true
			}
			if td.category == 'phishing' && res.ok && is_block_hit(res.answers, profile.block_ips) {
				phishing_direct_ok = true
			}
		}
	}

	if profile.ipv6.len > 0 {
		srv6 := profile.ipv6[0]
		p6_ip := query_dns(srv6, 'myip.opendns.com', dns_qtype_aaaa, timeout_ms)
		probes << p6_ip
		ipv6_direct_ok = p6_ip.ok && p6_ip.answers.len > 0
		ctrl.record_outcome(.udp_ipv6, ipv6_direct_ok, p6_ip.latency_ms)
		if profile.test_domains.len > 0 {
			p6_blk := query_dns(srv6, profile.test_domains[0].domain, dns_qtype_aaaa, timeout_ms)
			probes << p6_blk
		}
	}

	if profile.doh_url != '' {
		target_dom := if profile.test_domains.len > 0 {
			profile.test_domains[0].domain
		} else {
			'opendns.com'
		}
		pdoh := query_doh(profile.doh_url, target_dom, dns_qtype_a, timeout_ms)
		probes << pdoh
		doh_direct_ok = pdoh.ok && pdoh.answers.len > 0
		doh_adult_ok = doh_direct_ok && is_block_hit(pdoh.answers, profile.block_ips)
		ctrl.record_outcome(.doh_https, doh_direct_ok, pdoh.latency_ms)
	}

	captive := detect_captive_portal(timeout_ms)
	rec_transport := ctrl.select_best()

	// Probe local modem DNS relay directly (gateway:53) to eliminate OS-cache blind spots
	mut gw_checked := false
	mut gw_adult_ips := []string{}
	mut gw_adult_blocked := false
	if snap.gateway_ipv4 != '' {
		p_gw := query_dns(snap.gateway_ipv4, 'exampleadultsite.com', dns_qtype_a, timeout_ms)
		probes << p_gw
		if p_gw.ok {
			gw_checked = true
			gw_adult_ips = p_gw.answers.clone()
			gw_adult_blocked = is_block_hit(p_gw.answers, profile.block_ips)
		}
	}

	// Counterfactual control domain + target test domains through active OS resolver
	sys_control_ips := resolve_system('opendns.com')
	sys_adult_ips := resolve_system('exampleadultsite.com')
	sys_phish_ips := resolve_system('internetbadguys.com')

	control_resolved := sys_control_ips.len > 0
	control_blocked := is_block_hit(sys_control_ips, profile.block_ips)
	sys_adult_blocked := is_block_hit(sys_adult_ips, profile.block_ips)
	sys_phish_blocked := is_block_hit(sys_phish_ips, profile.block_ips)

	mut non_v4 := []string{}
	for ip in snap.dns_ipv4 {
		if ip !in profile.ipv4 {
			non_v4 << ip
		}
	}
	mut non_v6 := []string{}
	for ip6 in snap.dns_ipv6 {
		if ip6 !in profile.ipv6 {
			non_v6 << ip6
		}
	}
	ipv6_leak := non_v6.len > 0

	causal := evaluate_causal_dns_matrix(
		control_resolved,
		control_blocked,
		sys_adult_blocked,
		sys_phish_blocked,
		ipv4_direct_ok,
		ipv4_debug_valid,
		gw_checked,
		gw_adult_blocked,
		ipv6_leak,
	)

	frontier := compute_pareto_remediation(
		true,
		true,
		snap.dns_ipv6.len > 0,
		causal.transparent_proxy_suspected,
	)

	mut recs := []string{}
	if ipv4_direct_ok && adult_direct_ok && !causal.transparent_proxy_suspected {
		recs << '${profile.name} IPv4 (${profile.ipv4.join(', ')}) verificado sin secuestro UDP/53 del ISP (debug.opendns.com TXT OK).'
	} else if causal.transparent_proxy_suspected {
		recs << 'ALERTA: posible proxy transparente DNS del ISP en puerto 53; usa DNS cifrado (DoH/DoT).'
	} else {
		recs << 'No se pudo confirmar conectividad directa UDP/53 a ${profile.name}.'
	}
	if ipv6_leak {
		recs << 'FUGA DNS IPv6 DETECTADA (${non_v6.join(', ')}): configura también DNS IPv6 (${profile.ipv6.join(', ')}) en el módem o desactiva DNS IPv6 del ISP.'
	}
	if gw_checked && !gw_adult_blocked {
		recs << 'El relay DNS del módem (${snap.gateway_ipv4}:53) NO está filtrando exampleadultsite.com (${gw_adult_ips.join(', ')}).'
	}
	if !sys_adult_blocked {
		recs << 'El resolvedor activo del equipo NO bloquea contenido adulto. Ejecuta `openmodem apply` o `openmodem local-dns`.'
	}
	recs << 'Revisa que Chrome/Edge/Firefox no tengan DNS-over-HTTPS (DoH) apuntando a un proveedor sin filtrado.'

	fully := causal.verdict == 'PROTECTED_DUAL_STACK_VERIFIED'

	return DnsAuditReport{
		profile_id:                profile.id
		profile_name:              profile.name
		network:                   snap
		ipv4_direct_ok:            ipv4_direct_ok
		ipv4_debug_txt_valid:      ipv4_debug_valid
		ipv6_direct_ok:            ipv6_direct_ok
		doh_direct_ok:             doh_direct_ok
		doh_adult_filter_ok:       doh_adult_ok
		adult_filter_direct_ok:    adult_direct_ok
		phishing_filter_direct_ok: phishing_direct_ok
		system_protected_adult:    sys_adult_blocked
		system_protected_phishing: sys_phish_blocked
		ipv6_leak_detected:        ipv6_leak
		fully_protected:           fully
		captive_portal:            captive
		recommended_transport:     rec_transport
		system_control_ips:        sys_control_ips
		system_adult_ips:          sys_adult_ips
		system_phishing_ips:       sys_phish_ips
		gateway_adult_ips:         gw_adult_ips
		non_profile_ipv4_dns:      non_v4
		non_profile_ipv6_dns:      non_v6
		causal_matrix:             causal
		remediation_frontier:      frontier
		probes:                    probes
		recommendations:           recs
	}
}
