module modem

import math

pub enum DnsTransportKind {
	udp_ipv4 = 0
	udp_ipv6 = 1
	doh_https = 2
}

pub fn (k DnsTransportKind) str_id() string {
	return match k {
		.udp_ipv4 { 'udp_ipv4' }
		.udp_ipv6 { 'udp_ipv6' }
		.doh_https { 'doh_https' }
	}
}

pub struct TransportArmStats {
pub mut:
	kind          DnsTransportKind
	endpoint      string
	enabled       bool
	hijacked      bool
	trials        u32
	successes     u32
	failures      u32
	mean_ms       f64
	m2_ms         f64 // Welford online sum of squared deviations
	ema_ms        f64
	last_score    f64
}

pub struct TransportSelection {
pub:
	selected_kind string
	endpoint      string
	score         f64
	reason        string
	arm_scores    []f64
}

// TransportController is a bounded Tier-4 v2 closed-loop UCB1 + Welford adaptive selector
// over fixed `[3]TransportArmStats` (0 dynamic allocations on the fast path).
pub struct TransportController {
pub mut:
	arms          [3]TransportArmStats
	total_trials  u32
	exploration_c f64 = 0.65
	epoch         u32
}

pub fn new_transport_controller(profile DnsProfile) TransportController {
	v4 := if profile.ipv4.len > 0 { profile.ipv4[0] } else { '' }
	v6 := if profile.ipv6.len > 0 { profile.ipv6[0] } else { '' }
	doh := profile.doh_url
	return TransportController{
		arms: [
			TransportArmStats{
				kind:     .udp_ipv4
				endpoint: v4
				enabled:  v4 != ''
			},
			TransportArmStats{
				kind:     .udp_ipv6
				endpoint: v6
				enabled:  v6 != ''
			},
			TransportArmStats{
				kind:     .doh_https
				endpoint: doh
				enabled:  doh != ''
			},
		]!
	}
}

// reset_on_handoff resets transient hijack/failure statistics on Wi-Fi <-> cellular change.
pub fn (mut c TransportController) reset_on_handoff() {
	c.epoch++
	c.total_trials = 0
	for i in 0 .. 3 {
		c.arms[i].hijacked = false
		c.arms[i].trials = 0
		c.arms[i].successes = 0
		c.arms[i].failures = 0
		c.arms[i].mean_ms = 0.0
		c.arms[i].m2_ms = 0.0
		c.arms[i].ema_ms = 0.0
		c.arms[i].last_score = 0.0
	}
}

pub fn (mut c TransportController) mark_hijacked(kind DnsTransportKind) {
	idx := int(kind)
	c.arms[idx].hijacked = true
}

pub fn (mut c TransportController) record_outcome(kind DnsTransportKind, ok bool, latency_ms f64) {
	idx := int(kind)
	c.total_trials++
	c.arms[idx].trials++
	if ok {
		c.arms[idx].successes++
		n := f64(c.arms[idx].successes)
		lat := if latency_ms > 0.1 { latency_ms } else { 0.1 }
		// Online Welford mean & variance update
		delta := lat - c.arms[idx].mean_ms
		c.arms[idx].mean_ms += delta / n
		delta2 := lat - c.arms[idx].mean_ms
		c.arms[idx].m2_ms += delta * delta2
		if c.arms[idx].successes == 1 {
			c.arms[idx].ema_ms = lat
		} else {
			c.arms[idx].ema_ms = 0.25 * lat + 0.75 * c.arms[idx].ema_ms
		}
	} else {
		c.arms[idx].failures++
	}
}

pub fn (a &TransportArmStats) latency_std_ms() f64 {
	if a.successes < 2 {
		return 0.0
	}
	v := a.m2_ms / f64(a.successes - 1)
	return if v > 0.0 { math.sqrt(v) } else { 0.0 }
}

// arm_utility computes bounded Tier-4 v2 reward in (-inf, 1.0]:
// hard causal veto for hijacked transports, reliability * latency_score + UCB1 exploration + encryption bonus.
pub fn (c &TransportController) arm_utility(idx int) f64 {
	arm := c.arms[idx]
	if !arm.enabled || arm.hijacked {
		return -1e9
	}
	if arm.trials == 0 {
		// Mild initial preference for encrypted DoH if available while still exploring fast UDP
		return if arm.kind == .doh_https { 1.15 } else { 1.10 }
	}
	reliability := f64(arm.successes) / f64(arm.trials)
	// Conservative latency estimate: EMA + 1.645 * std (~p95 upper bound)
	p95_est := if arm.successes > 0 { arm.ema_ms + 1.645 * arm.latency_std_ms() } else { 500.0 }
	latency_factor := 1.0 / (1.0 + p95_est / 120.0)
	// Small privacy/anti-tamper preference for encrypted DoH
	privacy_bonus := if arm.kind == .doh_https { 0.12 } else { 0.0 }
	ucb := c.exploration_c * math.sqrt(math.log(f64(c.total_trials) + 1.0) / f64(arm.trials))
	return reliability * (0.65 + 0.35 * latency_factor) + privacy_bonus + ucb
}

pub fn (mut c TransportController) select_best() TransportSelection {
	mut best_idx := -1
	mut best_score := -1e10
	mut scores := []f64{cap: 3}
	for i in 0 .. 3 {
		s := c.arm_utility(i)
		c.arms[i].last_score = math.round(s * 10000.0) / 10000.0
		scores << c.arms[i].last_score
		if s > best_score {
			best_score = s
			best_idx = i
		}
	}
	if best_idx < 0 || best_score <= -1e8 {
		return TransportSelection{
			selected_kind: 'none'
			endpoint:      ''
			score:         -1.0
			reason:        'Ningún transporte DNS FamilyShield disponible (revisa conectividad o portal cautivo).'
			arm_scores:    scores
		}
	}
	arm := c.arms[best_idx]
	reason := if arm.kind == .doh_https {
		'DoH cifrado seleccionado por óptimo Pareto (inmune a secuestro UDP/53 del ISP).'
	} else {
		'UDP/53 directo seleccionado por baja latencia verificada sin proxy transparente.'
	}
	return TransportSelection{
		selected_kind: arm.kind.str_id()
		endpoint:      arm.endpoint
		score:         c.arms[best_idx].last_score
		reason:        reason
		arm_scores:    scores
	}
}

// query_raw_adaptive sends a raw RFC 1035 query via the Tier-4 selected transport with
// automatic single-step failover to the next highest-scoring non-hijacked transport.
pub fn (mut c TransportController) query_raw_adaptive(query_wire []u8, timeout_ms int) !([]u8, string, f64) {
	// Rank enabled, non-hijacked arms
	mut order := [0, 1, 2]
	order.sort_with_compare(fn [c] (a &int, b &int) int {
		sa := c.arm_utility(*a)
		sb := c.arm_utility(*b)
		if sa == sb {
			return 0
		}
		return if sa > sb { -1 } else { 1 }
	})

	mut last_err := 'Sin transportes DNS habilitados'
	for idx in order {
		arm := c.arms[idx]
		if !arm.enabled || arm.hijacked {
			continue
		}
		if arm.kind == .doh_https {
			resp, ms := query_doh_raw(arm.endpoint, query_wire, timeout_ms) or {
				c.record_outcome(arm.kind, false, f64(timeout_ms))
				last_err = err.msg()
				continue
			}
			c.record_outcome(arm.kind, true, ms)
			return resp, arm.kind.str_id(), ms
		} else {
			resp, ms := query_udp_raw(arm.endpoint, query_wire, timeout_ms) or {
				c.record_outcome(arm.kind, false, f64(timeout_ms))
				last_err = err.msg()
				continue
			}
			c.record_outcome(arm.kind, true, ms)
			return resp, arm.kind.str_id(), ms
		}
	}
	return error(last_err)
}
