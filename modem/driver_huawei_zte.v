module modem

import encoding.base64
import net.http
import regex

// ---------------------------------------------------------------------------
// Huawei ONT Driver (HG8245 / EG8145 / HG8012H — Telmex / Totalplay / GPON)
// ---------------------------------------------------------------------------
pub struct HuaweiOntDriver {
pub:
	gateway    string
	scheme     string
	base_url   string
	timeout_ms int
mut:
	cookies   map[string]string
	logged_in bool
}

pub fn new_huawei_ont_driver(gateway string, scheme string, timeout_ms int) &HuaweiOntDriver {
	sc := if scheme.trim_space() != '' { scheme.trim_space() } else { 'http' }
	tm := if timeout_ms > 0 { timeout_ms } else { 10000 }
	return &HuaweiOntDriver{
		gateway:    gateway
		scheme:     sc
		base_url:   '${sc}://${gateway}'
		timeout_ms: tm
	}
}

pub fn (d &HuaweiOntDriver) driver_id() string {
	return 'huawei_ont'
}

fn (mut d HuaweiOntDriver) req(path string, method string, form map[string]string) !TolerantHttpResp {
	url := '${d.base_url}/${path.trim_left('/')}'
	mut hdr := {
		'Referer': '${d.base_url}/'
	}
	mut body := ''
	if method == 'POST' {
		body = http.url_encode_form_data(form)
		hdr['Content-Type'] = 'application/x-www-form-urlencoded; charset=UTF-8'
	}
	resp := tolerant_http_request(url, method, hdr, d.cookies, body, d.timeout_ms, 262144)!
	for k, v in resp.cookies {
		if k != '' {
			d.cookies[k] = v
		}
	}
	return resp
}

pub fn (mut d HuaweiOntDriver) login(username string, password string) ! {
	tok_resp := d.req('asp/GetRandCount.asp', 'POST', map[string]string{})!
	rand_tok := tok_resp.body.trim_space().trim('\xef\xbb\xbf')
	if rand_tok == '' {
		return error('No se obtuvo token CSRF desde asp/GetRandCount.asp en Huawei ONT.')
	}
	res := d.req('login.cgi', 'POST', {
		'UserName':   username
		'PassWord':   base64.encode_str(password)
		'Language':   'english'
		'x.X_HW_Token': rand_tok
	})!
	low := res.body.to_lower()
	if res.status_code in [401, 403] || low.contains('login.cgi') || low.contains('incorrect') {
		return error('Autenticación rechazada por Huawei ONT (verifica usuario/contraseña).')
	}
	d.logged_in = true
}

pub fn (mut d HuaweiOntDriver) inspect() !ModemState {
	if !d.logged_in {
		return error('Debes iniciar sesión con login() antes de inspeccionar Huawei ONT.')
	}
	dhcp := d.req('html/bbsp/dhcpservercfg/dhcp2.asp', 'GET', map[string]string{}) or {
		TolerantHttpResp{}
	}
	c := parse_rdkb_page('html/bbsp/dhcpservercfg/dhcp2.asp', dhcp.body)
	v4_edit := c.dns_ipv4_editable || dhcp.body.contains('dnsMainPri')
	mut state := ModemState{
		driver_id:         d.driver_id()
		gateway:           d.gateway
		vendor:            'Huawei'
		model:             'Huawei HG/EG ONT'
		current_dns_ipv4:  extract_first_ipv4(dhcp.body)
		dns_ipv4_editable: v4_edit
		dns_ipv6_editable: dhcp.body.contains('DNSList') && dhcp.body.contains('IPv6')
		endpoints:         [c]
	}
	if !state.dns_ipv4_editable {
		state.warnings << 'Firmware ISP Huawei bloquea DNS LAN para este usuario; usa `openmodem serve-kit` o `openmodem protect`.'
	}
	state.remediation = compute_pareto_remediation(state.dns_ipv4_editable, state.dns_ipv6_editable,
		true, false)
	return state
}

pub fn (mut d HuaweiOntDriver) apply_dns(profile DnsProfile, dry_run bool) !DnsApplyResult {
	state := d.inspect()!
	if !state.dns_ipv4_editable {
		return error('DNS bloqueado en Huawei ONT para este usuario. Usa `openmodem serve-kit` o `openmodem protect`.')
	}
	d1 := if profile.ipv4.len > 0 { profile.ipv4[0] } else { '' }
	d2 := if profile.ipv4.len > 1 { profile.ipv4[1] } else { d1 }
	planned := [
		PlannedRequest{
			page:        'html/bbsp/dhcpservercfg/dhcp2.asp'
			method:      'POST'
			url:         '${d.base_url}/html/bbsp/dhcpservercfg/set.cgi?y=InternetGatewayDevice.LANDevice.1.LANHostConfigManagement&RequestFile=html/bbsp/dhcpservercfg/dhcp2.asp'
			path:        'html/bbsp/dhcpservercfg/set.cgi'
			config_info: {
				'y.DNSServers': '${d1},${d2}'
			}
		},
	]
	if dry_run {
		return DnsApplyResult{
			driver_id:        d.driver_id()
			gateway:          d.gateway
			profile_id:       profile.id
			dry_run:          true
			applied:          false
			planned_requests: planned
			warnings:         state.warnings
			message:          'Simulación Huawei ONT (--dry-run) lista. Ejecuta con `--apply` para escribir.'
		}
	}
	tok := (d.req('asp/GetRandCount.asp', 'POST', map[string]string{})!).body.trim_space()
	resp := d.req('html/bbsp/dhcpservercfg/set.cgi?y=InternetGatewayDevice.LANDevice.1.LANHostConfigManagement&RequestFile=html/bbsp/dhcpservercfg/dhcp2.asp',
		'POST', {
		'y.DNSServers': '${d1},${d2}'
		'x.X_HW_Token': tok
	})!
	if resp.status_code >= 400 {
		return error('Huawei ONT rechazó actualización DNS (HTTP ${resp.status_code}).')
	}
	return DnsApplyResult{
		driver_id:        d.driver_id()
		gateway:          d.gateway
		profile_id:       profile.id
		dry_run:          false
		applied:          true
		planned_requests: planned
		warnings:         state.warnings
		message:          'DNS actualizado en Huawei ONT. Renueva DHCP y ejecuta `openmodem check`.'
	}
}

pub fn (mut d HuaweiOntDriver) backup_config(output_path string) !string {
	return error('Exporta hw_ctree.xml desde Mantenimiento → Configuración y analízalo con `openmodem firmware scan ${output_path}`.')
}

pub fn (mut d HuaweiOntDriver) logout() {
	if d.logged_in {
		d.req('logout.cgi', 'POST', map[string]string{}) or {}
		d.logged_in = false
	}
}

// ---------------------------------------------------------------------------
// ZTE ONT Driver (F670L / F680 — getpage.gch WebUI)
// ---------------------------------------------------------------------------
pub struct ZteOntDriver {
pub:
	gateway    string
	scheme     string
	base_url   string
	timeout_ms int
mut:
	cookies   map[string]string
	logged_in bool
}

pub fn new_zte_ont_driver(gateway string, scheme string, timeout_ms int) &ZteOntDriver {
	sc := if scheme.trim_space() != '' { scheme.trim_space() } else { 'http' }
	tm := if timeout_ms > 0 { timeout_ms } else { 10000 }
	return &ZteOntDriver{
		gateway:    gateway
		scheme:     sc
		base_url:   '${sc}://${gateway}'
		timeout_ms: tm
	}
}

pub fn (d &ZteOntDriver) driver_id() string {
	return 'zte_ont'
}

fn (mut d ZteOntDriver) req(path string, method string, form map[string]string) !TolerantHttpResp {
	url := '${d.base_url}/${path.trim_left('/')}'
	mut hdr := {
		'Referer': '${d.base_url}/'
	}
	mut body := ''
	if method == 'POST' {
		body = http.url_encode_form_data(form)
		hdr['Content-Type'] = 'application/x-www-form-urlencoded; charset=UTF-8'
	}
	resp := tolerant_http_request(url, method, hdr, d.cookies, body, d.timeout_ms, 262144)!
	for k, v in resp.cookies {
		if k != '' {
			d.cookies[k] = v
		}
	}
	return resp
}

pub fn (mut d ZteOntDriver) login(username string, password string) ! {
	landing := d.req('', 'GET', map[string]string{})!
	mut re := regex.regex_opt(r'Frm_Logintoken[^0-9]*([0-9]+)') or {
		return error('Regex error')
	}
	s, e := re.find(landing.body)
	token := if s >= 0 && e > s && re.groups.len >= 2 {
		landing.body[re.groups[0]..re.groups[1]]
	} else {
		''
	}
	res := d.req('', 'POST', {
		'action':         'login'
		'Username':       username
		'Password':       password
		'Frm_Logintoken': token
	})!
	if res.status_code in [401, 403] || res.body.contains('Frm_Logintoken') {
		return error('Autenticación rechazada por ZTE ONT (verifica credenciales).')
	}
	d.logged_in = true
}

pub fn (mut d ZteOntDriver) inspect() !ModemState {
	if !d.logged_in {
		return error('Debes iniciar sesión antes de inspeccionar ZTE ONT.')
	}
	pg := d.req('getpage.gch?pid=1002&nextpage=net_dhcp_dynamic_t.gch', 'GET', map[string]string{}) or {
		TolerantHttpResp{}
	}
	c := parse_rdkb_page('net_dhcp_dynamic_t.gch', pg.body)
	v4_edit := c.dns_ipv4_editable || pg.body.contains('Frm_DNSServer1')
	mut state := ModemState{
		driver_id:         d.driver_id()
		gateway:           d.gateway
		vendor:            'ZTE'
		model:             'ZTE F670L / F680 ONT'
		current_dns_ipv4:  extract_first_ipv4(pg.body)
		dns_ipv4_editable: v4_edit
		dns_ipv6_editable: pg.body.contains('DNSServer1v6')
		endpoints:         [c]
	}
	if !state.dns_ipv4_editable {
		state.warnings << 'ZTE ONT no expone Frm_DNSServer1 editable; usa `openmodem serve-kit` o `openmodem protect`.'
	}
	state.remediation = compute_pareto_remediation(state.dns_ipv4_editable, state.dns_ipv6_editable,
		true, false)
	return state
}

pub fn (mut d ZteOntDriver) apply_dns(profile DnsProfile, dry_run bool) !DnsApplyResult {
	state := d.inspect()!
	if !state.dns_ipv4_editable {
		return error('DNS bloqueado en ZTE ONT. Usa `openmodem serve-kit` o `openmodem protect`.')
	}
	d1 := if profile.ipv4.len > 0 { profile.ipv4[0] } else { '' }
	d2 := if profile.ipv4.len > 1 { profile.ipv4[1] } else { d1 }
	planned := [
		PlannedRequest{
			page:        'net_dhcp_dynamic_t.gch'
			method:      'POST'
			url:         '${d.base_url}/getpage.gch?pid=1002&nextpage=net_dhcp_dynamic_t.gch'
			path:        'getpage.gch?pid=1002&nextpage=net_dhcp_dynamic_t.gch'
			config_info: {
				'IF_ACTION':      'apply'
				'Frm_DNSServer1': d1
				'Frm_DNSServer2': d2
			}
		},
	]
	if dry_run {
		return DnsApplyResult{
			driver_id:        d.driver_id()
			gateway:          d.gateway
			profile_id:       profile.id
			dry_run:          true
			applied:          false
			planned_requests: planned
			warnings:         state.warnings
			message:          'Simulación ZTE ONT (--dry-run) lista. Ejecuta con `--apply` para escribir.'
		}
	}
	resp := d.req(planned[0].path, 'POST', planned[0].config_info)!
	if resp.status_code >= 400 {
		return error('ZTE ONT rechazó cambio DNS (HTTP ${resp.status_code}).')
	}
	return DnsApplyResult{
		driver_id:        d.driver_id()
		gateway:          d.gateway
		profile_id:       profile.id
		dry_run:          false
		applied:          true
		planned_requests: planned
		warnings:         state.warnings
		message:          'DNS actualizado en ZTE ONT. Renueva DHCP y ejecuta `openmodem check`.'
	}
}

pub fn (mut d ZteOntDriver) backup_config(output_path string) !string {
	return error('Exporta config.bin desde la WebUI ZTE y analízalo con `openmodem firmware scan ${output_path}`.')
}

pub fn (mut d ZteOntDriver) logout() {
	d.logged_in = false
}
