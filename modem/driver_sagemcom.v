module modem

import encoding.base64
import json2
import net.http
import os
import regex

pub struct SagemcomRdkbDriver {
pub:
	gateway    string
	scheme     string
	base_url   string
	timeout_ms int
mut:
	cookies      map[string]string
	x_csrf_token string
	logged_in    bool
}

pub fn new_sagemcom_rdkb_driver(gateway string, scheme string, timeout_ms int) &SagemcomRdkbDriver {
	sc := if scheme.trim_space() != '' { scheme.trim_space() } else { 'http' }
	tm := if timeout_ms > 0 { timeout_ms } else { 12000 }
	return &SagemcomRdkbDriver{
		gateway:    gateway
		scheme:     sc
		base_url:   '${sc}://${gateway}'
		timeout_ms: tm
	}
}

pub fn (d &SagemcomRdkbDriver) driver_id() string {
	return 'sagemcom_rdkb'
}

// encode_rdkb_password replicates `base64encode(utf16to8(password))` from Sagemcom `/cmn/js/base64.js`.
pub fn encode_rdkb_password(password string) string {
	return base64.encode_str(password)
}

fn attr_value(tag string, name string) string {
	pat := '${name}="([^"]*)"'
	vals := extract_regex_group1(tag, pat)
	if vals.len > 0 {
		return vals[0]
	}
	pat2 := "${name}='([^']*)'"
	vals2 := extract_regex_group1(tag, pat2)
	if vals2.len > 0 {
		return vals2[0]
	}
	return ''
}

pub fn parse_rdkb_page(page_name string, html string) EndpointContract {
	mut fields := []FormFieldMeta{}
	mut v4_edit := false
	mut v6_edit := false
	mut notes := []string{}

	mut re_inp := regex.regex_opt(r'<input[^>]+>') or {
		return EndpointContract{
			page: page_name
		}
	}
	mut pos := 0
	for pos < html.len {
		start, end := re_inp.find(html[pos..])
		if start < 0 || end <= start {
			break
		}
		tag := html[pos + start..pos + end]
		pos += end
		id := attr_value(tag, 'id')
		name := attr_value(tag, 'name')
		key := if id != '' { id } else { name }
		if key == '' {
			continue
		}
		kind := attr_value(tag, 'type').to_lower()
		val := attr_value(tag, 'value')
		low_tag := tag.to_lower()
		disabled := low_tag.contains('disabled')
		readonly := low_tag.contains('readonly')

		fields << FormFieldMeta{
			key:      key
			id:       id
			name:     name
			kind:     if kind != '' { kind } else { 'text' }
			value:    val
			disabled: disabled
			readonly: readonly
		}

		low_key := key.to_lower()
		if low_key.contains('dns') && !disabled && !readonly && kind != 'hidden' {
			if low_key.contains('v6') || low_key.contains('ipv6') {
				v6_edit = true
			} else {
				v4_edit = true
			}
		}
	}

	sites := extract_ajax_sites(page_name, html)
	mut action_url := ''
	for s in sites {
		low_u := s.url.to_lower()
		if low_u.contains('set') || low_u.contains('dns') || low_u.contains('ip') {
			action_url = s.url
			break
		}
	}
	if action_url == '' && sites.len > 0 {
		action_url = sites[0].url
	}

	if !v4_edit && html.contains('Primary DNS Server (IPv4)') {
		notes << 'Etiqueta DNS IPv4 presente, pero los inputs están ocultos o en solo lectura.'
	}
	if !v6_edit && html.contains('Primary DNS Server (IPv6)') {
		notes << 'Etiqueta DNS IPv6 presente, pero los inputs están ocultos o en solo lectura.'
	}

	return EndpointContract{
		page:              page_name
		action_url:        action_url
		method:            'POST'
		fields:            fields
		ajax_sites:        sites
		dns_ipv4_editable: v4_edit
		dns_ipv6_editable: v6_edit
		notes:             notes
	}
}

fn (mut d SagemcomRdkbDriver) request(path string, method string, form map[string]string, extra_headers map[string]string) !TolerantHttpResp {
	url := '${d.base_url}/${path.trim_left('/')}'
	mut hdr := {
		'Referer': '${d.base_url}/'
	}
	for k, v in extra_headers {
		hdr[k] = v
	}

	mut body_data := ''
	if method == 'POST' {
		mut payload := form.clone()
		if csrfp := d.cookies['csrfp_token'] {
			if 'csrfp_token' !in payload {
				payload['csrfp_token'] = csrfp
			}
		}
		body_data = http.url_encode_form_data(payload)
		hdr['Content-Type'] = 'application/x-www-form-urlencoded; charset=UTF-8'
	}

	resp := tolerant_http_request(url, method, hdr, d.cookies, body_data, d.timeout_ms, 524288)!
	for k, v in resp.cookies {
		if k != '' {
			d.cookies[k] = v
		}
	}
	return resp
}

fn (mut d SagemcomRdkbDriver) refresh_ajax_csrf() {
	resp := d.request('actionHandler/ajax_at_a_glance.php', 'HEAD', map[string]string{},
		map[string]string{}) or { return }
	tok := resp.headers['x-csrf-token'] or { '' }
	if tok != '' {
		d.x_csrf_token = tok
	}
}

pub fn (mut d SagemcomRdkbDriver) login(username string, password string) ! {
	r0 := d.request('index.php', 'GET', map[string]string{}, map[string]string{})!
	if r0.status_code >= 500 {
		return error('El módem respondió HTTP ${r0.status_code} en index.php')
	}
	encoded_pw := encode_rdkb_password(password)
	r1 := d.request('check.php', 'POST', {
		'username': username
		'password': encoded_pw
	}, map[string]string{})!

	low := r1.body.to_lower()
	failed_markers := [
		'incorrect username',
		'incorrect password',
		'wrong password',
		'action="check.php"',
		'login failed',
		'contraseña incorrecta',
	]
	if r1.status_code == 401 || r1.status_code == 403 {
		return error('Autenticación rechazada por Sagemcom (HTTP ${r1.status_code}).')
	}
	for m in failed_markers {
		if low.contains(m) {
			return error('Autenticación rechazada por Sagemcom (verifica usuario y contraseña del panel).')
		}
	}
	d.refresh_ajax_csrf()
	d.logged_in = true
}

fn extract_first_ipv4(text string) []string {
	mut re := regex.regex_opt(r'[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+') or { return []string{} }
	mut out := []string{}
	mut pos := 0
	for pos < text.len {
		s, e := re.find(text[pos..])
		if s < 0 || e <= s {
			break
		}
		cand := text[pos + s..pos + e]
		pos += e
		if is_valid_ipv4(cand) && cand !in out {
			out << cand
		}
	}
	return out
}

pub fn (mut d SagemcomRdkbDriver) inspect() !ModemState {
	if !d.logged_in {
		return error('Debes iniciar sesión con login() antes de inspeccionar el módem.')
	}
	mut state := ModemState{
		driver_id: d.driver_id()
		gateway:   d.gateway
		vendor:    'Sagemcom'
	}

	sw := d.request('software.php', 'GET', map[string]string{}, map[string]string{}) or {
		TolerantHttpResp{}
	}
	hw := d.request('hardware.php', 'GET', map[string]string{}, map[string]string{}) or {
		TolerantHttpResp{}
	}
	local_pg := d.request('local_ip_configuration.php', 'GET', map[string]string{}, map[string]string{}) or {
		TolerantHttpResp{}
	}
	wan_pg := d.request('sagemcom_network.php', 'GET', map[string]string{}, map[string]string{}) or {
		TolerantHttpResp{}
	}

	combined := '${sw.body}\n${hw.body}\n${wan_pg.body}'
	models := extract_regex_group1(combined, r'(FAST[0-9]+[A-Z0-9_-]*)')
	if models.len > 0 {
		state.model = models[0]
	}

	local_c := parse_rdkb_page('local_ip_configuration.php', local_pg.body)
	wan_c := parse_rdkb_page('sagemcom_network.php', wan_pg.body)
	state.endpoints = [local_c, wan_c]
	state.dns_ipv4_editable = local_c.dns_ipv4_editable || wan_c.dns_ipv4_editable
	state.dns_ipv6_editable = local_c.dns_ipv6_editable || wan_c.dns_ipv6_editable

	// Gather observed IPv4 DNS values from form inputs
	for c in state.endpoints {
		for f in c.fields {
			if f.key.to_lower().contains('dns') && is_valid_ipv4(f.value)
				&& f.value !in state.current_dns_ipv4 {
				state.current_dns_ipv4 << f.value
			}
			if f.key.to_lower().contains('dns') && is_valid_ipv6(f.value)
				&& f.value !in state.current_dns_ipv6 {
				state.current_dns_ipv6 << f.value
			}
		}
	}
	if state.current_dns_ipv4.len == 0 {
		idx := wan_pg.body.index('Primary DNS') or { -1 }
		if idx >= 0 {
			end := if idx + 450 < wan_pg.body.len { idx + 450 } else { wan_pg.body.len }
			for ip in extract_first_ipv4(wan_pg.body[idx..end]) {
				if ip !in state.current_dns_ipv4 {
					state.current_dns_ipv4 << ip
				}
			}
		}
	}

	if !state.dns_ipv4_editable {
		state.warnings << 'El firmware ISP no expone inputs editables de DNS IPv4 en local_ip_configuration.php ni sagemcom_network.php.'
	}
	if !state.dns_ipv6_editable {
		state.warnings << 'El firmware ISP no expone inputs editables de DNS IPv6; verifica fuga IPv6 con `openmodem check`.'
	}
	state.remediation = compute_pareto_remediation(
		state.dns_ipv4_editable,
		state.dns_ipv6_editable,
		true,
		false,
	)
	return state
}

pub fn build_sagemcom_dns_plan(base_url string, state ModemState, profile DnsProfile) []PlannedRequest {
	mut plans := []PlannedRequest{}
	dns1_v4 := if profile.ipv4.len >= 1 { profile.ipv4[0] } else { '' }
	dns2_v4 := if profile.ipv4.len >= 2 { profile.ipv4[1] } else { dns1_v4 }
	dns1_v6 := if profile.ipv6.len >= 1 { profile.ipv6[0] } else { '' }
	dns2_v6 := if profile.ipv6.len >= 2 { profile.ipv6[1] } else { dns1_v6 }
	oct1 := dns1_v4.split('.')
	oct2 := dns2_v4.split('.')

	for c in state.endpoints {
		if !(c.dns_ipv4_editable || c.dns_ipv6_editable) || c.action_url == '' {
			continue
		}
		mut payload := map[string]string{}
		for f in c.fields {
			if f.disabled {
				continue
			}
			if f.value != '' {
				payload[f.key] = f.value
			}
		}
		for f in c.fields {
			low := f.key.to_lower()
			if !low.contains('dns') || f.disabled || f.readonly {
				continue
			}
			is_v6 := low.contains('v6') || low.contains('ipv6')
			is_sec := low.contains('sec') || low.contains('dns2') || low.contains('alt')
			if is_v6 && c.dns_ipv6_editable {
				payload[f.key] = if is_sec { dns2_v6 } else { dns1_v6 }
			} else if !is_v6 && c.dns_ipv4_editable {
				last_ch := low[low.len - 1]
				if (low.ends_with('_1') || low.ends_with('_2') || low.ends_with('_3')
					|| low.ends_with('_4')) && oct1.len == 4 && oct2.len == 4 {
					idx := int(last_ch - `1`)
					payload[f.key] = if is_sec { oct2[idx] } else { oct1[idx] }
				} else {
					payload[f.key] = if is_sec { dns2_v4 } else { dns1_v4 }
				}
			}
		}
		plans << PlannedRequest{
			page:        c.page
			method:      'POST'
			url:         '${base_url}/${c.action_url.trim_left('/')}'
			path:        c.action_url
			config_info: payload
		}
	}
	return plans
}

pub fn (mut d SagemcomRdkbDriver) apply_dns(profile DnsProfile, dry_run bool) !DnsApplyResult {
	state := d.inspect()!
	planned := build_sagemcom_dns_plan(d.base_url, state, profile)
	if planned.len == 0 {
		return error('DNS bloqueado por firmware ISP: no hay campos DNS editables para el usuario actual. Usa `openmodem local-dns` o revisa el frente de Pareto en `openmodem inspect`.')
	}
	if dry_run {
		return DnsApplyResult{
			driver_id:        d.driver_id()
			gateway:          d.gateway
			profile_id:       profile.id
			dry_run:          true
			applied:          false
			planned_requests: planned
			warnings:         state.warnings
			message:          'Simulación (--dry-run) lista sin modificar el módem. Ejecuta con `--apply` para escribir.'
		}
	}

	d.refresh_ajax_csrf()
	mut hdrs := {
		'X-Requested-With': 'XMLHttpRequest'
	}
	if d.x_csrf_token != '' {
		hdrs['X-Csrf-Token'] = d.x_csrf_token
	}
	for req in planned {
		resp := d.request(req.path, 'POST', {
			'configInfo': json2.encode(req.config_info)
		}, hdrs)!
		if resp.status_code >= 400 {
			return error('El módem rechazó el cambio en ${req.path} (HTTP ${resp.status_code})')
		}
	}
	return DnsApplyResult{
		driver_id:        d.driver_id()
		gateway:          d.gateway
		profile_id:       profile.id
		dry_run:          false
		applied:          true
		planned_requests: planned
		warnings:         state.warnings
		message:          'Perfil ${profile.name} enviado al módem Sagemcom. Espera 1-2 minutos, renueva DHCP y ejecuta `openmodem check`.'
	}
}

pub fn (mut d SagemcomRdkbDriver) backup_config(output_path string) !string {
	if !d.logged_in {
		return error('Debes iniciar sesión antes de descargar un respaldo.')
	}
	resp := d.request('at_downloading.php', 'GET', map[string]string{}, map[string]string{})!
	if resp.status_code != 200 || resp.body.len == 0 {
		return error('No se pudo descargar respaldo desde at_downloading.php (HTTP ${resp.status_code}).')
	}
	parent := os.dir(output_path)
	if parent != '' && parent != '.' {
		os.mkdir_all(parent)!
	}
	os.write_file(output_path, resp.body)!
	return output_path
}

pub fn (mut d SagemcomRdkbDriver) logout() {
	if d.logged_in {
		d.request('logout.php', 'GET', map[string]string{}, map[string]string{}) or {}
		d.logged_in = false
	}
}
