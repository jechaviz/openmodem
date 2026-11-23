module modem

fn test_bayesian_classifier_sagemcom_high_confidence() {
	feats := ['brand_sagemcom', 'rdkb_webui', 'owasp_csrfp', 'form_check_php', 'oui_sagemcom', 'token_fast3890']
	res := bayesian_classify(feats, ['/', '/language/lang.js'])
	assert res.rankings.len >= 5
	assert res.rankings[0].driver_id == 'sagemcom_rdkb'
	assert res.rankings[0].posterior > 0.99
	assert res.shannon_entropy_bits < 0.05
	assert res.next_best_probe == '' // Already certain, no redundant probe wasted
}

fn test_bayesian_classifier_ambiguous_recommends_eig_probe() {
	res := bayesian_classify([]string{}, ['/'])
	assert res.shannon_entropy_bits > 2.0
	assert res.next_best_probe != ''
	assert res.expected_info_gain_bits > 0.1
}

fn test_causal_dns_matrix_verdicts() {
	// Fully protected dual-stack
	ok := evaluate_causal_dns_matrix(true, false, true, true, true, true, true, true, false)
	assert ok.verdict == 'PROTECTED_DUAL_STACK_VERIFIED'
	assert ok.delta_selective_adult_filter == 1.0

	// IPv6 leak despite IPv4 adult block
	leak := evaluate_causal_dns_matrix(true, false, true, true, true, true, true, true, true)
	assert leak.verdict == 'PARTIALLY_PROTECTED_IPV6_LEAK'

	// Transparent ISP DNS proxy witness (direct UDP/53 replies, debug TXT fails)
	hijack := evaluate_causal_dns_matrix(true, false, false, false, true, false, false, false, false)
	assert hijack.transparent_proxy_suspected
	assert hijack.verdict == 'ISP_TRANSPARENT_DNS_PROXY_DETECTED'

	// Wildcard block false positive (control domain also blocked)
	wild := evaluate_causal_dns_matrix(true, true, true, true, true, true, true, true, false)
	assert wild.verdict == 'FALSE_POSITIVE_WILDCARD_BLOCK'
	assert wild.delta_selective_adult_filter == 0.0
}

fn test_pareto_remediation_uses_vnsga_non_dominated_sort() {
	// When modem supports both IPv4+IPv6 DNS, modem_dual_stack_dns dominates local_os_dual_stack
	frontier := compute_pareto_remediation(true, true, true, false)
	assert frontier.len >= 3
	mut opt_ids := []string{}
	for o in frontier {
		if o.pareto_optimal {
			opt_ids << o.id
		}
	}
	assert 'modem_dual_stack_dns' in opt_ids
	assert 'bridge_plus_openwrt' in opt_ids
	assert 'local_os_dual_stack' !in opt_ids // Dominated by modem_dual_stack_dns (0.05, 1.0) < (0.30, 1.2)
}

fn test_shannon_entropy_and_avalanche_classification() {
	zeros := []u8{len: 256, init: 0}
	assert byte_shannon_entropy(zeros) == 0.0

	mut uniform := []u8{cap: 256}
	for i in 0 .. 256 {
		uniform << u8(i)
	}
	assert byte_shannon_entropy(uniform) == 8.0

	// Sparse plaintext edit (only 1 character changed in 32 bytes)
	a := 'ssid=HomeNet_24G;channel=6;ok=1!'.bytes()
	b := 'ssid=HomeNet_50G;channel=6;ok=1!'.bytes()
	sparse := avalanche_test(a, b)
	assert sparse.classification == 'sparse_structured_or_plaintext_edit'

	// Simulated cryptographic avalanche (~50% bit flips across 32 bytes)
	mut c1 := []u8{cap: 32}
	mut c2 := []u8{cap: 32}
	for i in 0 .. 32 {
		c1 << u8(0xaa)
		c2 << u8(0x55 ^ u8(i & 0x0f))
	}
	// Flip ~half the bits cleanly
	mut d1 := []u8{len: 32, init: 0x00}
	mut d2 := []u8{len: 32, init: 0x0f}
	aval := avalanche_test(d1, d2)
	assert aval.classification == 'crypto_avalanche_or_checksum'
	assert aval.bit_flip_ratio == 0.5
}
