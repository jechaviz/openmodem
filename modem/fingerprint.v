module modem

import regex

pub struct ProbeResult {
pub mut:
	gateway                 string
	scheme                  string
	url                     string
	reachable               bool
	status_code             int
	server_header           string
	csrf_header             string
	set_cookie_header       string
	title                   string
	body_excerpt            string
	scripts                 []string
	forms                   []string
	mac                     string
	oui_vendor              string
	detected_model_token    string
	chipset_hint            string
	has_local_ip_dns_ui     bool
	has_sagemcom_wan_dns_ui bool
	has_backup_restore_ui   bool
	probed_paths            []string
	scope_plan_summary      string
	lang_js_pages           []string
	upnp_devices            []UpnpDeviceInfo
	error_msg               string
}

pub struct FingerprintReport {
pub:
	probe      ProbeResult
	bayesian   PosteriorSummary
	top_driver string
	top_vendor string
	top_model  string
	confidence f64
	supported  bool
}

pub fn lookup_oui(mac string) string {
	clean := mac.trim_space().to_lower().replace('-', ':')
	parts := clean.split(':')
	if parts.len < 3 {
		return ''
	}
	prefix := '${parts[0]}:${parts[1]}:${parts[2]}'
	table := {
		'9c:24:72': 'Sagemcom Broadband SAS'
		'a0:1b:29': 'Sagemcom Broadband SAS'
		'e8:f1:b0': 'Sagemcom Broadband SAS'
		'44:e1:37': 'Arris / CommScope'
		'00:1d:d1': 'Arris / CommScope'
		'48:46:fb': 'Huawei Technologies'
		'00:e0:fc': 'Huawei Technologies'
		'f4:6d:2f': 'ZTE Corporation'
		'54:22:f8': 'ZTE Corporation'
		'c4:ea:1d': 'Technicolor / Vantiva'
		'e0:b9:e5': 'Technicolor / Vantiva'
		'34:ef:b6': 'Nokia / Alcatel-Lucent'
		'50:c7:bf': 'TP-Link Technologies'
	}
	return table[prefix] or { '' }
}

fn fetch_passive(url string, timeout_ms int) !TolerantHttpResp {
	return tolerant_http_request(url, 'GET', map[string]string{}, map[string]string{}, '',
		timeout_ms, 262144)
}

fn extract_regex_group1(text string, pattern string) []string {
	mut re := regex.regex_opt(pattern) or { return []string{} }
	mut out := []string{}
	mut pos := 0
	for pos < text.len {
		start, end := re.find(text[pos..])
		if start < 0 || end <= start {
			break
		}
		if re.groups.len >= 2 {
			g_start := pos + re.groups[0]
			g_end := pos + re.groups[1]
			if g_start >= 0 && g_end > g_start && g_end <= text.len {
				val := text[g_start..g_end].trim_space()
				if val != '' && val !in out {
					out << val
				}
			}
		}
		pos += end
	}
	return out
}

fn passive_scope_summary(gateway string) string {
	kind := if is_valid_ipv4(gateway) {
		'ipv4_lan_gateway'
	} else if is_valid_ipv6(gateway) {
		'ipv6_lan_gateway'
	} else {
		'host'
	}
	return 'target=${gateway} kind=${kind} probes=http,https(passive_only) planned=true'
}

pub fn probe_gateway(gateway string, mac string, timeout_ms int) ProbeResult {
	scope_summary := passive_scope_summary(gateway)
	oui := lookup_oui(mac)
	mut last_err := ''

	for scheme in ['http', 'https'] {
		url := '${scheme}://${gateway}/'
		resp := fetch_passive(url, timeout_ms) or {
			last_err = err.msg()
			continue
		}

		body := resp.body
		titles := extract_regex_group1(body, r'<title[^>]*>([^<]+)</title>')
		title := if titles.len > 0 { titles[0] } else { '' }
		scripts := extract_regex_group1(body, r'<script[^>]+src="([^"]+)"')
		forms := extract_regex_group1(body, r'<form[^>]+action="([^"]+)"')

		mut pr := ProbeResult{
			gateway:            gateway
			scheme:             scheme
			url:                url
			reachable:          true
			status_code:        resp.status_code
			server_header:      resp.headers['server'] or { '' }
			csrf_header:        resp.headers['x-csrf-protection'] or { '' }
			set_cookie_header:  resp.headers['set-cookie'] or { '' }
			title:              title
			body_excerpt:       if body.len > 12288 { body[..12288] } else { body }
			scripts:            scripts
			forms:              forms
			mac:                mac
			oui_vendor:         oui
			probed_paths:       ['/']
			scope_plan_summary: scope_summary
		}

		// Passive EIG-guided follow-up: fetch /language/lang.js ONLY if referenced in landing scripts
		mut has_lang_js := false
		for s in scripts {
			if s.contains('language/lang.js') {
				has_lang_js = true
				break
			}
		}
		if has_lang_js {
			pr.probed_paths << '/language/lang.js'
			lang_resp := fetch_passive('${scheme}://${gateway}/language/lang.js', timeout_ms) or {
				TolerantHttpResp{}
			}
			if lang_resp.status_code == 200 && lang_resp.body.len > 0 {
				lb := lang_resp.body
				models := extract_regex_group1(lb, r'"(FAST[0-9]+[A-Z0-9_-]*)"')
				if models.len > 0 {
					pr.detected_model_token = models[0]
				}
				if lb.contains('Broadcom') {
					pr.chipset_hint = 'Broadcom'
				}
				pr.has_local_ip_dns_ui = lb.contains('Primary DNS Server (IPv4):')
				pr.has_sagemcom_wan_dns_ui = lb.contains('sagemcom_network_php')
					&& lb.contains('Primary DNS Server (IPv6):')
				pr.has_backup_restore_ui = lb.contains('backup_restore_php')
				pr.lang_js_pages = extract_regex_group1(lb, r'\s([a-zA-Z0-9_]+_php):')
			}
		}
		ssdp := discover_upnp_igd(gateway, 1200)
		if ssdp.devices.len > 0 {
			pr.upnp_devices = ssdp.devices
			if pr.detected_model_token == '' && ssdp.devices[0].model_name != '' {
				pr.detected_model_token = ssdp.devices[0].model_name
			}
		}
		return pr
	}

	return ProbeResult{
		gateway:            gateway
		scheme:             'http'
		url:                'http://${gateway}/'
		reachable:          false
		mac:                mac
		oui_vendor:         oui
		scope_plan_summary: scope_summary
		error_msg:          if last_err != '' {
			last_err
		} else {
			'No se pudo conectar al gateway por HTTP ni HTTPS'
		}
	}
}

pub fn extract_evidence_features(probe ProbeResult) []string {
	mut feats := []string{}
	low_title := probe.title.to_lower()
	low_body := probe.body_excerpt.to_lower()
	low_srv := probe.server_header.to_lower()
	low_csrf := probe.csrf_header.to_lower()
	low_scripts := probe.scripts.join(' ').to_lower()
	low_oui := probe.oui_vendor.to_lower()

	if low_title.contains('sagemcom') || low_body.contains('logo_sagemcom') {
		feats << 'brand_sagemcom'
	}
	if low_scripts.contains('comcast.js') || low_body.contains('at_a_glance') {
		feats << 'rdkb_webui'
	}
	if low_csrf.contains('owasp csrfp') || low_scripts.contains('csrfprotector.js') {
		feats << 'owasp_csrfp'
	}
	if 'check.php' in probe.forms {
		feats << 'form_check_php'
	}
	if low_oui.contains('sagemcom') {
		feats << 'oui_sagemcom'
	}
	if probe.detected_model_token != '' {
		feats << 'token_fast3890'
	}
	if low_title.contains('luci') || low_body.contains('/cgi-bin/luci')
		|| low_body.contains('luci-static') {
		feats << 'luci_marker'
	}
	if low_srv.contains('uhttpd') {
		feats << 'server_uhttpd'
	}
	if low_title.contains('huawei') {
		feats << 'brand_huawei'
	}
	if low_body.contains('getrandcount.asp') {
		feats << 'huawei_randcount'
	}
	if low_oui.contains('huawei') {
		feats << 'oui_huawei'
	}
	if low_title.contains('zte') {
		feats << 'brand_zte'
	}
	if low_body.contains('getpage.gch') {
		feats << 'zte_getpage'
	}
	if low_oui.contains('zte') {
		feats << 'oui_zte'
	}
	if low_title.contains('technicolor') {
		feats << 'brand_technicolor'
	}
	if low_body.contains('login.lp') {
		feats << 'technicolor_login_lp'
	}
	if low_oui.contains('technicolor') {
		feats << 'oui_technicolor'
	}
	if low_title.contains('nokia') || low_title.contains('alcatel') {
		feats << 'brand_nokia'
	}
	if low_oui.contains('nokia') {
		feats << 'oui_nokia'
	}
	return feats
}

pub fn classify_probe(probe ProbeResult) FingerprintReport {
	feats := extract_evidence_features(probe)
	bayes := bayesian_classify(feats, probe.probed_paths)
	top := bayes.rankings[0]
	model := if probe.detected_model_token != '' {
		probe.detected_model_token
	} else if top.matched_features.len > 0 {
		top.family
	} else if probe.title != '' {
		probe.title
	} else {
		'Desconocido'
	}
	return FingerprintReport{
		probe:      probe
		bayesian:   bayes
		top_driver: if top.matched_features.len > 0 { top.driver_id } else { 'unknown' }
		top_vendor: if top.matched_features.len > 0 {
			top.vendor
		} else if probe.oui_vendor != '' {
			probe.oui_vendor
		} else {
			'Desconocido'
		}
		top_model:  model
		confidence: top.posterior
		supported:  top.matched_features.len > 0 && top.supported
	}
}
