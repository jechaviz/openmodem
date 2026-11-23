module modem

fn test_transport_controller_ucb_and_hijack_veto() {
	mut ctrl := new_transport_controller(opendns_familyshield_profile())
	// Initial selection prefers encrypted DoH while all arms are untried
	init_sel := ctrl.select_best()
	assert init_sel.selected_kind == 'doh_https'

	// Record fast UDP/53 + slower DoH
	for _ in 0 .. 5 {
		ctrl.record_outcome(.udp_ipv4, true, 12.0)
		ctrl.record_outcome(.udp_ipv6, true, 15.0)
		ctrl.record_outcome(.doh_https, true, 35.0)
	}
	assert ctrl.arms[int(DnsTransportKind.udp_ipv4)].mean_ms == 12.0

	// Mark UDP IPv4 & IPv6 hijacked -> causal veto forces DoH immediately
	ctrl.mark_hijacked(.udp_ipv4)
	ctrl.mark_hijacked(.udp_ipv6)
	sel := ctrl.select_best()
	assert sel.selected_kind == 'doh_https'
	assert ctrl.arm_utility(int(DnsTransportKind.udp_ipv4)) < -1e8

	// Handoff resets hijack flags for new network
	ctrl.reset_on_handoff()
	assert !ctrl.arms[int(DnsTransportKind.udp_ipv4)].hijacked
	assert ctrl.epoch == 1
}

fn test_captive_portal_classification_and_base64url() {
	assert classify_captive_http_status(204, '') == 'online_clear'
	assert classify_captive_http_status(302, 'http://wifi.hotel.local/login') == 'captive_portal_required'
	assert classify_captive_http_status(200, '') == 'captive_portal_required'
	assert classify_captive_http_status(503, '') == 'offline_or_blocked'

	encoded := encode_base64url_nopad([u8(0xab), 0xcd, 0x01])
	assert !encoded.contains('=')
	assert encoded.len == 4
}

fn test_ipv4_and_ipv6_dns_packet_roundtrip_and_checksums() {
	dns_q := build_dns_query('exampleadultsite.com', dns_qtype_a, 0x1337) or { panic(err) }

	// 1. Craft IPv4 UDP/53 packet: 10.0.0.2:54321 -> 8.8.8.8:53
	udp_len := 8 + dns_q.len
	tot4 := 20 + udp_len
	mut pkt4 := []u8{len: tot4}
	pkt4[0] = 0x45
	pkt4[2] = u8(tot4 >> 8)
	pkt4[3] = u8(tot4 & 0xff)
	pkt4[8] = 64
	pkt4[9] = 17
	pkt4[12] = 10
	pkt4[15] = 2
	pkt4[16] = 8
	pkt4[17] = 8
	pkt4[18] = 8
	pkt4[19] = 8
	// UDP header
	pkt4[20] = u8(54321 >> 8)
	pkt4[21] = u8(54321 & 0xff)
	pkt4[22] = 0
	pkt4[23] = 53
	pkt4[24] = u8(udp_len >> 8)
	pkt4[25] = u8(udp_len & 0xff)
	for i, b in dns_q {
		pkt4[28 + i] = b
	}

	parsed4 := extract_dns_from_ip_packet(pkt4) or { panic(err) }
	assert parsed4.ip_version == 4
	assert parsed4.src_port == 54321
	assert parsed4.dst_port == 53
	assert parsed4.dns_payload == dns_q

	reply4 := build_dns_ip_reply(parsed4, dns_q) or { panic(err) }
	assert reply4.len == tot4
	// Verify swapped IPs (8.8.8.8 -> 10.0.0.2) and ports (53 -> 54321)
	assert reply4[12] == 8 && reply4[16] == 10 && reply4[19] == 2
	assert ((u16(reply4[20]) << 8) | u16(reply4[21])) == 53
	assert ((u16(reply4[22]) << 8) | u16(reply4[23])) == 54321
	// RFC 1071 verification: checksum over header including checksum field must equal 0
	assert internet_checksum(reply4[..20]) == 0

	// 2. Craft IPv6 UDP/53 packet: 2001:db8::2:40000 -> 2620:119:35::123:53
	tot6 := 40 + udp_len
	mut pkt6 := []u8{len: tot6}
	pkt6[0] = 0x60
	pkt6[4] = u8(udp_len >> 8)
	pkt6[5] = u8(udp_len & 0xff)
	pkt6[6] = 17
	pkt6[7] = 64
	pkt6[8] = 0x20
	pkt6[9] = 0x01
	pkt6[23] = 0x02
	pkt6[24] = 0x26
	pkt6[25] = 0x20
	pkt6[39] = 0x23
	pkt6[40] = u8(40000 >> 8)
	pkt6[41] = u8(40000 & 0xff)
	pkt6[42] = 0
	pkt6[43] = 53
	pkt6[44] = u8(udp_len >> 8)
	pkt6[45] = u8(udp_len & 0xff)
	for i, b in dns_q {
		pkt6[48 + i] = b
	}

	parsed6 := extract_dns_from_ip_packet(pkt6) or { panic(err) }
	assert parsed6.ip_version == 6
	assert parsed6.src_port == 40000
	reply6 := build_dns_ip_reply(parsed6, dns_q) or { panic(err) }
	assert reply6.len == tot6
	assert reply6[8] == 0x26 && reply6[24] == 0x20
	assert ((u16(reply6[40]) << 8) | u16(reply6[41])) == 53
	assert ((u16(reply6[42]) << 8) | u16(reply6[43])) == 40000
}

fn test_dns_cache_txid_rewrite_and_expiry() {
	q1 := build_dns_query('opendns.com', dns_qtype_a, 0x1111) or { panic(err) }
	q2 := build_dns_query('opendns.com', dns_qtype_a, 0x2222) or { panic(err) }
	assert extract_question_key(q1) == 'opendns.com:1'

	mut fake_resp := q1.clone()
	fake_resp[2] = 0x81
	fake_resp[3] = 0x80

	mut cache := DnsCache{}
	cache.put(q1, fake_resp, 60, 1000)

	// Hit before expiry rewrites TXID to 0x2222
	hit := cache.get(q2, 1030) or { panic('expected cache hit') }
	assert hit[0] == 0x22 && hit[1] == 0x22
	assert cache.hits == 1

	// Expired at t=1100
	if _ := cache.get(q2, 1100) {
		assert false, 'cache entry should have expired'
	}
}

fn test_c_abi_guards() {
	ver := unsafe { cstring_to_vstring(c_openmodem_version()) }
	assert ver == '0.3.0'
	mut out := []u8{len: 64}
	bad := c_openmodem_process_ip_packet(unsafe { nil }, 0, out.data, out.len, 0, 1000)
	assert bad == -1
}
