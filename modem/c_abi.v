module modem

import json2

fn alloc_c_string(s string) &char {
	mut buf := unsafe { C.malloc(s.len + 1) }
	if buf == unsafe { nil } {
		return unsafe { nil }
	}
	unsafe {
		vmemcpy(buf, s.str, s.len)
		(&u8(buf))[s.len] = 0
	}
	return unsafe { &char(buf) }
}

@[export: 'openmodem_version']
pub fn c_openmodem_version() &char {
	return c'0.2.0'
}

@[export: 'openmodem_free_string']
pub fn c_openmodem_free_string(ptr &char) {
	if ptr != unsafe { nil } {
		unsafe {
			C.free(voidptr(ptr))
		}
	}
}

// openmodem_check_json runs the full Tier-4 v2 causal DNS + DoH + captive portal audit
// and returns a heap-allocated JSON C string (release via `openmodem_free_string`).
@[export: 'openmodem_check_json']
pub fn c_openmodem_check_json(profile_cstr &char, timeout_ms int) &char {
	prof_id := if profile_cstr != unsafe { nil } {
		unsafe { cstring_to_vstring(profile_cstr) }
	} else {
		default_profile_id
	}
	prof := get_profile(prof_id) or { opendns_familyshield_profile() }
	tm := if timeout_ms > 0 { timeout_ms } else { 3000 }
	report := audit_dns(prof, none, tm)
	return alloc_c_string(json2.encode(report))
}

// openmodem_discover_json passively fingerprints the LAN gateway and returns JSON.
@[export: 'openmodem_discover_json']
pub fn c_openmodem_discover_json(gateway_cstr &char, timeout_ms int) &char {
	snap := discover_network()
	gw_arg := if gateway_cstr != unsafe { nil } {
		unsafe { cstring_to_vstring(gateway_cstr) }
	} else {
		''
	}
	gw := if gw_arg.trim_space() != '' { gw_arg.trim_space() } else { snap.gateway_ipv4 }
	if gw == '' {
		return alloc_c_string('{"error":"no_gateway_detected"}')
	}
	tm := if timeout_ms > 0 { timeout_ms } else { 4000 }
	probe := probe_gateway(gw, snap.gateway_mac, tm)
	fp := classify_probe(probe)
	return alloc_c_string(json2.encode(fp))
}

// openmodem_process_ip_packet processes a raw IPv4/IPv6 UDP/53 TUN packet through OpenDNS
// FamilyShield (mode: 0=auto, 1=doh, 2=udp) and writes the reply IP packet into out_ptr.
// Returns reply length in bytes, or a negative error code on failure.
@[export: 'openmodem_process_ip_packet']
pub fn c_openmodem_process_ip_packet(pkt_ptr &u8, pkt_len int, out_ptr &u8, out_cap int, mode int, timeout_ms int) int {
	if pkt_ptr == unsafe { nil } || out_ptr == unsafe { nil } || pkt_len < 28 || out_cap < 28 {
		return -1
	}
	mut pkt := []u8{len: pkt_len}
	unsafe {
		vmemcpy(pkt.data, pkt_ptr, pkt_len)
	}
	force_mode := match mode {
		1 { 'doh' }
		2 { 'udp' }
		else { 'auto' }
	}
	tm := if timeout_ms > 0 { timeout_ms } else { 3500 }
	mut engine := new_proxy_engine(opendns_familyshield_profile(), force_mode, tm)
	reply, _, _ := engine.handle_ip_packet(pkt) or { return -2 }
	if reply.len > out_cap {
		return -3
	}
	unsafe {
		vmemcpy(out_ptr, reply.data, reply.len)
	}
	return reply.len
}
