module modem

import regex

pub struct TokenDependency {
pub:
	name        string
	source      string
	transport   string
	observed_in string
}

pub struct AjaxMutationSite {
pub:
	page                 string
	method               string
	url                  string
	js_config_keys       []string
	requires_csrf_header bool
}

pub struct StateTransition {
pub:
	from_state string
	event      string
	to_state   string
}

pub struct ModemBlueprint {
pub mut:
	gateway           string
	vendor            string
	model             string
	scheme            string
	auth_endpoint     string
	password_encoding string = 'plaintext'
	csrf_tokens       []TokenDependency
	dns_pages         []string
	ajax_sites        []AjaxMutationSite
	state_transitions []StateTransition
	notes             []string
}

pub fn extract_ajax_sites(page_name string, html string) []AjaxMutationSite {
	mut sites := []AjaxMutationSite{}
	mut seen := []string{}
	// Locate actionHandler / ajax URLs inside inline JS (avoid \x27 inside V regex classes)
	mut re_url := regex.regex_opt('url\\s*:\\s*["\']([^"\']+)["\']') or { return sites }
	mut pos := 0
	for pos < html.len {
		start, end := re_url.find(html[pos..])
		if start < 0 || end <= start {
			break
		}
		abs_start := pos + start
		mut url := ''
		if re_url.groups.len >= 2 {
			gs := pos + re_url.groups[0]
			ge := pos + re_url.groups[1]
			if gs >= 0 && ge > gs && ge <= html.len {
				url = html[gs..ge].trim_space()
			}
		}
		pos += end
		if url == '' || url in seen {
			continue
		}
		if !(url.contains('actionHandler') || url.contains('ajax') || url.contains('rpc')
			|| url.contains('api')) {
			continue
		}
		seen << url

		win_start := if abs_start > 900 { abs_start - 900 } else { 0 }
		win_end := if abs_start + 300 < html.len { abs_start + 300 } else { html.len }
		window := html[win_start..win_end]
		method := if window.to_lower().contains('"get"') || window.to_lower().contains("'get'") {
			'GET'
		} else {
			'POST'
		}
		raw_keys := extract_regex_group1(window, r'"([a-zA-Z0-9_]+)"\s*:')
		mut keys := []string{}
		for k in raw_keys {
			lk := k.to_lower()
			if (lk.contains('dns') || lk.contains('dhcp') || lk.contains('ip')) && k !in keys {
				keys << k
			}
		}
		sites << AjaxMutationSite{
			page:                 page_name
			method:               method
			url:                  url
			js_config_keys:       keys
			requires_csrf_header: html.contains('X-Csrf-Token') || html.contains('csrfp_token')
		}
	}
	return sites
}

pub fn synthesize_blueprint(report FingerprintReport) ModemBlueprint {
	probe := report.probe
	mut bp := ModemBlueprint{
		gateway: probe.gateway
		vendor:  report.top_vendor
		model:   report.top_model
		scheme:  probe.scheme
	}

	if probe.forms.len > 0 {
		bp.auth_endpoint = probe.forms[0]
	}
	low_html := probe.body_excerpt.to_lower()
	if low_html.contains('base64encode') {
		bp.password_encoding = 'base64(utf8(password))'
	} else if low_html.contains('sha256(') {
		bp.password_encoding = 'sha256'
	} else if low_html.contains('md5(') {
		bp.password_encoding = 'md5'
	}

	if probe.set_cookie_header.contains('PHPSESSID') {
		bp.csrf_tokens << TokenDependency{
			name:        'PHPSESSID'
			source:      'cookie'
			transport:   'http_header'
			observed_in: 'landing Set-Cookie'
		}
	}
	if probe.set_cookie_header.contains('csrfp_token') || probe.body_excerpt.contains('csrfp_token') {
		bp.csrf_tokens << TokenDependency{
			name:        'csrfp_token'
			source:      'cookie'
			transport:   'form_field'
			observed_in: 'OWASP CSRFP (csrfprotector.js)'
		}
	}
	if probe.body_excerpt.contains('X-Csrf-Token') {
		heads := extract_regex_group1(probe.body_excerpt, r"open\('HEAD',\s*'([^']+)'")
		src := if heads.len > 0 { 'HEAD ${heads[0]}' } else { 'HEAD response header' }
		bp.csrf_tokens << TokenDependency{
			name:        'X-Csrf-Token'
			source:      'header'
			transport:   'http_header'
			observed_in: src
		}
	}

	for page_key in probe.lang_js_pages {
		low := page_key.to_lower()
		if low.contains('local_ip') || low.contains('sagemcom_network') || low.contains('wan')
			|| low.contains('dns') || low.contains('backup') {
			php_name := page_key.trim_right('_php') + '.php'
			if php_name !in bp.dns_pages {
				bp.dns_pages << php_name
			}
		}
	}

	bp.ajax_sites = extract_ajax_sites('index.php', probe.body_excerpt)

	auth_ep := if bp.auth_endpoint != '' { bp.auth_endpoint } else { '/login' }
	bp.state_transitions = [
		StateTransition{
			from_state: 'UNAUTH'
			event:      'GET ${probe.scheme}://${probe.gateway}/'
			to_state:   'SESSION_COOKIES'
		},
		StateTransition{
			from_state: 'SESSION_COOKIES'
			event:      'POST ${auth_ep} (${bp.password_encoding})'
			to_state:   'AUTHENTICATED'
		},
		StateTransition{
			from_state: 'AUTHENTICATED'
			event:      'CSRF handshake -> inspect DNS endpoints'
			to_state:   'CONTRACT_VERIFIED'
		},
		StateTransition{
			from_state: 'CONTRACT_VERIFIED'
			event:      'POST DNS mutation (--dry-run / --apply) -> causal DNS verification'
			to_state:   'FAMILYSHIELD_ACTIVE'
		},
	]

	if bp.auth_endpoint == '' {
		bp.notes << 'No se detectó formulario estático de login; la autenticación podría renderizarse dinámicamente vía JS/SPA.'
	}
	return bp
}
