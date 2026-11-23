module modem

import math
import math.bits
import vnsga

pub struct BayesianHypothesis {
pub:
	driver_id        string
	family           string
	vendor           string
	prior            f64
	log_odds_weights map[string]f64
	supported        bool
	research_hint    string
}

pub struct BayesianClassification {
pub:
	driver_id        string
	family           string
	vendor           string
	posterior        f64
	log_evidence     f64
	matched_features []string
	supported        bool
	research_hint    string
}

pub struct PosteriorSummary {
pub:
	rankings                []BayesianClassification
	shannon_entropy_bits    f64
	next_best_probe         string
	expected_info_gain_bits f64
}

pub fn modem_hypotheses() []BayesianHypothesis {
	return [
		BayesianHypothesis{
			driver_id:        'sagemcom_rdkb'
			family:           'Sagemcom RDK-B DOCSIS Gateway'
			vendor:           'Sagemcom'
			prior:            0.20
			log_odds_weights: {
				'brand_sagemcom': 3.4
				'rdkb_webui':     2.8
				'owasp_csrfp':    2.1
				'form_check_php': 1.6
				'oui_sagemcom':   2.4
				'token_fast3890': 4.0
			}
			supported:        true
			research_hint:    'Broadcom DOCSIS (referencia: jclehner/bcm2-utils para perfiles F@st 3890).'
		},
		BayesianHypothesis{
			driver_id:        'openwrt_luci'
			family:           'OpenWrt / LuCI'
			vendor:           'OpenWrt'
			prior:            0.18
			log_odds_weights: {
				'luci_marker':   4.2
				'server_uhttpd': 1.8
			}
			supported:        true
			research_hint:    'Soporte nativo vía UCI/LuCI JSON-RPC.'
		},
		BayesianHypothesis{
			driver_id:        'huawei_ont'
			family:           'Huawei ONT (Dopra/VRP)'
			vendor:           'Huawei'
			prior:            0.18
			log_odds_weights: {
				'brand_huawei':     3.2
				'huawei_randcount': 3.8
				'oui_huawei':       2.4
			}
			supported:        false
			research_hint:    'Referencias: logon84/Hacking_Huawei_HG8012H_ONT, Hack GPON, SapitoSucio/Telmex-nt.'
		},
		BayesianHypothesis{
			driver_id:        'zte_ont'
			family:           'ZTE ONT'
			vendor:           'ZTE'
			prior:            0.16
			log_odds_weights: {
				'brand_zte':   3.2
				'zte_getpage': 3.8
				'oui_zte':     2.4
			}
			supported:        false
			research_hint:    'Referencia de respaldos: mkst/zte-config-utility.'
		},
		BayesianHypothesis{
			driver_id:        'technicolor_homeware'
			family:           'Technicolor / Vantiva Homeware'
			vendor:           'Technicolor / Vantiva'
			prior:            0.14
			log_odds_weights: {
				'brand_technicolor':    3.2
				'technicolor_login_lp': 3.6
				'oui_technicolor':      2.4
			}
			supported:        false
			research_hint:    'Referencia: hack-technicolor/hack-technicolor.'
		},
		BayesianHypothesis{
			driver_id:        'nokia_ont'
			family:           'Nokia / Alcatel-Lucent ONT'
			vendor:           'Nokia'
			prior:            0.14
			log_odds_weights: {
				'brand_nokia': 3.2
				'oui_nokia':   2.4
			}
			supported:        false
			research_hint:    'Referencias: nokia-router-cfg-tool.py, hwti/G-010S-A, Hack GPON.'
		},
	]
}

pub fn passive_probe_likelihoods() map[string]map[string]f64 {
	return {
		'/language/lang.js':     {
			'sagemcom_rdkb':        0.92
			'openwrt_luci':         0.02
			'huawei_ont':           0.05
			'zte_ont':              0.03
			'technicolor_homeware': 0.03
			'nokia_ont':            0.03
		}
		'/cgi-bin/luci':         {
			'sagemcom_rdkb':        0.01
			'openwrt_luci':         0.95
			'huawei_ont':           0.01
			'zte_ont':              0.01
			'technicolor_homeware': 0.15
			'nokia_ont':            0.02
		}
		'/asp/GetRandCount.asp': {
			'sagemcom_rdkb':        0.01
			'openwrt_luci':         0.01
			'huawei_ont':           0.90
			'zte_ont':              0.02
			'technicolor_homeware': 0.01
			'nokia_ont':            0.02
		}
		'/getpage.gch':          {
			'sagemcom_rdkb':        0.01
			'openwrt_luci':         0.01
			'huawei_ont':           0.01
			'zte_ont':              0.90
			'technicolor_homeware': 0.01
			'nokia_ont':            0.01
		}
	}
}

fn round4(v f64) f64 {
	return math.round(v * 10000.0) / 10000.0
}

pub fn shannon_entropy_probs(probs []f64) f64 {
	mut total := 0.0
	for p in probs {
		if p > 1e-12 {
			total -= p * math.log2(p)
		}
	}
	return round4(total)
}

pub fn expected_information_gain(posteriors map[string]f64, likelihoods map[string]f64) f64 {
	mut base_probs := []f64{cap: posteriors.len}
	for _, p in posteriors {
		base_probs << p
	}
	h_before := shannon_entropy_probs(base_probs)
	mut p_hit := 0.0
	for k, p in posteriors {
		l := if k in likelihoods { likelihoods[k] } else { 0.05 }
		p_hit += p * l
	}
	p_miss := 1.0 - p_hit

	mut h_after := 0.0
	if p_hit > 1e-12 {
		mut post_hit := []f64{cap: posteriors.len}
		for k, p in posteriors {
			l := if k in likelihoods { likelihoods[k] } else { 0.05 }
			post_hit << (p * l) / p_hit
		}
		h_after += p_hit * shannon_entropy_probs(post_hit)
	}
	if p_miss > 1e-12 {
		mut post_miss := []f64{cap: posteriors.len}
		for k, p in posteriors {
			l := if k in likelihoods { likelihoods[k] } else { 0.05 }
			post_miss << (p * (1.0 - l)) / p_miss
		}
		h_after += p_miss * shannon_entropy_probs(post_miss)
	}
	gain := h_before - h_after
	return round4(if gain > 0.0 { gain } else { 0.0 })
}

pub fn bayesian_classify(observed_features []string, already_probed []string) PosteriorSummary {
	hyps := modem_hypotheses()
	mut log_scores := map[string]f64{}
	mut matched := map[string][]string{}
	mut max_log := -1e30

	for hyp in hyps {
		mut score := math.log(if hyp.prior > 1e-9 { hyp.prior } else { 1e-9 })
		mut hits := []string{}
		for feat, weight in hyp.log_odds_weights {
			if feat in observed_features {
				score += weight
				hits << feat
			}
		}
		hits.sort()
		log_scores[hyp.driver_id] = score
		matched[hyp.driver_id] = hits
		if score > max_log {
			max_log = score
		}
	}

	mut exp_scores := map[string]f64{}
	mut z := 0.0
	for k, v in log_scores {
		ev := math.exp(v - max_log)
		exp_scores[k] = ev
		z += ev
	}
	mut posteriors := map[string]f64{}
	mut prob_list := []f64{cap: hyps.len}
	for hyp in hyps {
		p := exp_scores[hyp.driver_id] / z
		posteriors[hyp.driver_id] = p
		prob_list << p
	}

	mut rankings := []BayesianClassification{cap: hyps.len}
	for hyp in hyps {
		rankings << BayesianClassification{
			driver_id:        hyp.driver_id
			family:           hyp.family
			vendor:           hyp.vendor
			posterior:        round4(posteriors[hyp.driver_id])
			log_evidence:     math.round(log_scores[hyp.driver_id] * 1000.0) / 1000.0
			matched_features: matched[hyp.driver_id]
			supported:        hyp.supported
			research_hint:    hyp.research_hint
		}
	}
	rankings.sort(a.posterior > b.posterior)

	h_bits := shannon_entropy_probs(prob_list)
	mut best_probe := ''
	mut best_eig := 0.0
	if h_bits > 0.25 {
		for probe_path, model in passive_probe_likelihoods() {
			if probe_path in already_probed {
				continue
			}
			eig := expected_information_gain(posteriors, model)
			if eig > best_eig {
				best_eig = eig
				best_probe = probe_path
			}
		}
	}
	return PosteriorSummary{
		rankings:                rankings
		shannon_entropy_bits:    h_bits
		next_best_probe:         best_probe
		expected_info_gain_bits: best_eig
	}
}

pub struct CausalDnsMatrix {
pub:
	delta_selective_adult_filter    f64
	delta_selective_phishing_filter f64
	transparent_proxy_suspected     bool
	gateway_relay_checked           bool
	gateway_relay_filtered          bool
	ipv6_bypass_witness             bool
	control_domain_ok               bool
	verdict                         string
}

pub fn evaluate_causal_dns_matrix(
	control_resolved bool,
	control_blocked bool,
	system_adult_blocked bool,
	system_phishing_blocked bool,
	direct_v4_ok bool,
	direct_v4_debug_valid bool,
	gateway_checked bool,
	gateway_adult_blocked bool,
	ipv6_leak_detected bool,
) CausalDnsMatrix {
	ctrl_ind := if control_blocked { 1.0 } else { 0.0 }
	delta_adult := (if system_adult_blocked { 1.0 } else { 0.0 }) - ctrl_ind
	delta_phishing := (if system_phishing_blocked { 1.0 } else { 0.0 }) - ctrl_ind
	proxy_suspected := direct_v4_ok && !direct_v4_debug_valid

	verdict := if !control_resolved {
		'DNS_OFFLINE_OR_BROKEN'
	} else if control_blocked {
		'FALSE_POSITIVE_WILDCARD_BLOCK'
	} else if proxy_suspected {
		'ISP_TRANSPARENT_DNS_PROXY_DETECTED'
	} else if delta_adult >= 1.0 && delta_phishing >= 1.0 && !ipv6_leak_detected {
		'PROTECTED_DUAL_STACK_VERIFIED'
	} else if delta_adult >= 1.0 && ipv6_leak_detected {
		'PARTIALLY_PROTECTED_IPV6_LEAK'
	} else {
		'UNPROTECTED'
	}

	return CausalDnsMatrix{
		delta_selective_adult_filter:    delta_adult
		delta_selective_phishing_filter: delta_phishing
		transparent_proxy_suspected:     proxy_suspected
		gateway_relay_checked:           gateway_checked
		gateway_relay_filtered:          gateway_adult_blocked
		ipv6_bypass_witness:             ipv6_leak_detected
		control_domain_ok:               control_resolved && !control_blocked
		verdict:                         verdict
	}
}

pub struct RemediationOption {
pub:
	id                  string
	title               string
	residual_leak_risk  f64
	disruption_mdl_cost f64
	pareto_optimal      bool
	pareto_rank         int
	rationale           string
}

// compute_pareto_remediation uses `vnsga.fast_non_dominated_sort` over the 2-objective
// space (residual_leak_risk, disruption_mdl_cost) to return exact Pareto fronts.
pub fn compute_pareto_remediation(
	modem_v4_editable bool,
	modem_v6_editable bool,
	ipv6_present bool,
	transparent_proxy bool,
) []RemediationOption {
	mut raw := []RemediationOption{}
	if transparent_proxy {
		raw << RemediationOption{
			id:                  'encrypted_dns_doh_dot'
			title:               'DNS cifrado (DoH/DoT) en router secundario o clientes'
			residual_leak_risk:  0.05
			disruption_mdl_cost: 2.5
			rationale:           'Evade la intercepción transparente UDP/53 del ISP mediante DNS cifrado.'
		}
	}
	if modem_v4_editable && (modem_v6_editable || !ipv6_present) {
		raw << RemediationOption{
			id:                  'modem_dual_stack_dns'
			title:               'Configurar OpenDNS FamilyShield IPv4 + IPv6 directamente en el módem'
			residual_leak_risk:  0.05
			disruption_mdl_cost: 1.0
			rationale:           'Protege toda la red doméstica (móviles, TVs, consolas) con costo operativo mínimo.'
		}
	} else if modem_v4_editable && ipv6_present && !modem_v6_editable {
		raw << RemediationOption{
			id:                  'modem_v4_only'
			title:               'Configurar solo DNS IPv4 en el módem (riesgo alto por fuga IPv6)'
			residual_leak_risk:  0.55
			disruption_mdl_cost: 1.0
			rationale:           'Clientes dual-stack consultan el DNS IPv6 del ISP antes que IPv4.'
		}
		raw << RemediationOption{
			id:                  'modem_v4_plus_disable_isp_v6_dns'
			title:               'Configurar DNS IPv4 en módem + deshabilitar DNS IPv6 del ISP / stateless RA'
			residual_leak_risk:  0.10
			disruption_mdl_cost: 1.8
			rationale:           'Elimina la fuga IPv6 manteniendo el filtrado centralizado en el módem.'
		}
	}
	raw << RemediationOption{
		id:                  'local_os_dual_stack'
		title:               'Aplicar FamilyShield IPv4 + IPv6 en el sistema operativo (`openmodem local-dns`)'
		residual_leak_risk:  0.30
		disruption_mdl_cost: 1.2
		rationale:           'Protege inmediatamente este equipo aunque el firmware del ISP bloquee DNS.'
	}
	raw << RemediationOption{
		id:                  'bridge_plus_openwrt'
		title:               'Modo Bridge + router OpenWrt / DNS local (AdGuard Home o Pi-hole con upstream FamilyShield)'
		residual_leak_risk:  0.02
		disruption_mdl_cost: 3.5
		rationale:           'Control total IPv4+IPv6, bloqueo de UDP/53 externo no autorizado y cero dependencia del ISP.'
	}

	mut objectives := [][]f64{cap: raw.len}
	for c in raw {
		objectives << [c.residual_leak_risk, c.disruption_mdl_cost]
	}
	fronts := vnsga.fast_non_dominated_sort(objectives)
	mut rank_by_idx := []int{len: raw.len, init: 99}
	for f_idx, front in fronts {
		for idx in front {
			if idx >= 0 && idx < rank_by_idx.len {
				rank_by_idx[idx] = f_idx
			}
		}
	}

	mut out := []RemediationOption{cap: raw.len}
	for i, c in raw {
		rank := rank_by_idx[i]
		out << RemediationOption{
			id:                  c.id
			title:               c.title
			residual_leak_risk:  c.residual_leak_risk
			disruption_mdl_cost: c.disruption_mdl_cost
			pareto_optimal:      rank == 0
			pareto_rank:         rank
			rationale:           c.rationale
		}
	}
	out.sort_with_compare(fn (a &RemediationOption, b &RemediationOption) int {
		if a.pareto_rank != b.pareto_rank {
			return if a.pareto_rank < b.pareto_rank { -1 } else { 1 }
		}
		if a.residual_leak_risk != b.residual_leak_risk {
			return if a.residual_leak_risk < b.residual_leak_risk { -1 } else { 1 }
		}
		if a.disruption_mdl_cost != b.disruption_mdl_cost {
			return if a.disruption_mdl_cost < b.disruption_mdl_cost { -1 } else { 1 }
		}
		return 0
	})
	return out
}

// byte_shannon_entropy computes exact H(X) in bits/byte over [0.0, 8.0] using a fixed [256]u32 stack table.
pub fn byte_shannon_entropy(data []u8) f64 {
	if data.len == 0 {
		return 0.0
	}
	mut counts := [256]u32{}
	for b in data {
		counts[b]++
	}
	n := f64(data.len)
	mut h := 0.0
	for c in counts {
		if c > 0 {
			p := f64(c) / n
			h -= p * math.log2(p)
		}
	}
	return round4(h)
}

pub struct AvalancheStats {
pub:
	changed_bytes    int
	total_bytes      int
	changed_bits     int
	total_bits       int
	bit_flip_ratio   f64
	binomial_z_score f64
	classification   string
}

// avalanche_test classifies a mutated binary region using Hamming bit flips and binomial z-score (H0: p=0.5).
pub fn avalanche_test(region_a []u8, region_b []u8) AvalancheStats {
	n := if region_a.len < region_b.len { region_a.len } else { region_b.len }
	if n == 0 {
		return AvalancheStats{
			classification: 'empty'
		}
	}
	mut changed_bytes := 0
	mut changed_bits := 0
	for i in 0 .. n {
		diff := region_a[i] ^ region_b[i]
		if diff != 0 {
			changed_bytes++
			changed_bits += bits.ones_count_8(diff)
		}
	}
	total_bits := n * 8
	ratio := f64(changed_bits) / f64(total_bits)
	z := (f64(changed_bits) - 0.5 * f64(total_bits)) / math.sqrt(0.25 * f64(total_bits))

	label := if n >= 8 && ratio >= 0.35 && ratio <= 0.65 && math.abs(z) <= 3.5 {
		'crypto_avalanche_or_checksum'
	} else if n <= 8 && changed_bytes == n {
		'compact_checksum_or_counter'
	} else if ratio < 0.25 {
		'sparse_structured_or_plaintext_edit'
	} else {
		'dense_compressed_or_reencoded_region'
	}

	return AvalancheStats{
		changed_bytes:    changed_bytes
		total_bytes:      n
		changed_bits:     changed_bits
		total_bits:       total_bits
		bit_flip_ratio:   round4(ratio)
		binomial_z_score: math.round(z * 1000.0) / 1000.0
		classification:   label
	}
}
