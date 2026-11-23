module modem

import json2
import net.http
import time

pub struct OpenWrtLuciDriver {
pub:
	gateway    string
	scheme     string
	base_url   string
	timeout_ms int
mut:
	token string
}

struct LuciRpcAuthResp {
	result string
	error  string
}

pub fn new_openwrt_luci_driver(gateway string, scheme string, timeout_ms int) &OpenWrtLuciDriver {
	sc := if scheme.trim_space() != '' { scheme.trim_space() } else { 'http' }
	tm := if timeout_ms > 0 { timeout_ms } else { 10000 }
	return &OpenWrtLuciDriver{
		gateway:    gateway
		scheme:     sc
		base_url:   '${sc}://${gateway}'
		timeout_ms: tm
	}
}

pub fn (d &OpenWrtLuciDriver) driver_id() string {
	return 'openwrt_luci'
}

fn (d &OpenWrtLuciDriver) rpc_raw(endpoint string, payload_json string) !string {
	mut url := '${d.base_url}/cgi-bin/luci/rpc/${endpoint}'
	if d.token != '' && endpoint != 'auth' {
		url = '${url}?auth=${d.token}'
	}
	dur := i64(d.timeout_ms) * time.millisecond
	resp := http.fetch(http.FetchConfig{
		url:           url
		method:        .post
		data:          payload_json
		header:        http.new_header(key: .content_type, value: 'application/json')
		read_timeout:  dur
		write_timeout: dur
		validate:      false
		max_retries:   1
	})!
	if resp.status_code >= 400 {
		return error('LuCI RPC HTTP ${resp.status_code} en ${endpoint}')
	}
	return resp.body
}

pub fn (mut d OpenWrtLuciDriver) login(username string, password string) ! {
	req := '{"id":1,"method":"login","params":[${json2.encode(username)},${json2.encode(password)}]}'
	body := d.rpc_raw('auth', req)!
	parsed := json2.decode[LuciRpcAuthResp](body) or {
		return error('Respuesta LuCI RPC inválida en auth.login')
	}
	if parsed.result == '' {
		return error('Autenticación LuCI RPC rechazada (verifica luci-mod-rpc y credenciales).')
	}
	d.token = parsed.result
}

pub fn (mut d OpenWrtLuciDriver) inspect() !ModemState {
	if d.token == '' {
		return error('Debes iniciar sesión con login() antes de inspeccionar OpenWrt.')
	}
	wan_raw := d.rpc_raw('uci', '{"id":2,"method":"get_all","params":["network","wan"]}') or { '' }
	return ModemState{
		driver_id:         d.driver_id()
		gateway:           d.gateway
		vendor:            'OpenWrt'
		model:             'OpenWrt / LuCI'
		current_dns_ipv4:  extract_first_ipv4(wan_raw)
		dns_ipv4_editable: true
		dns_ipv6_editable: true
		remediation:       compute_pareto_remediation(true, true, true, false)
	}
}

pub fn (mut d OpenWrtLuciDriver) apply_dns(profile DnsProfile, dry_run bool) !DnsApplyResult {
	v4_list := json2.encode(profile.ipv4)
	v6_list := json2.encode(profile.ipv6)
	planned := [
		PlannedRequest{
			page:        'uci:network.wan'
			method:      'POST'
			url:         '${d.base_url}/cgi-bin/luci/rpc/uci'
			path:        'uci'
			config_info: {
				'peerdns': '0'
				'dns_v4':  v4_list
			}
		},
		PlannedRequest{
			page:        'uci:network.wan6'
			method:      'POST'
			url:         '${d.base_url}/cgi-bin/luci/rpc/uci'
			path:        'uci'
			config_info: {
				'peerdns': '0'
				'dns_v6':  v6_list
			}
		},
		PlannedRequest{
			page:        'uci:firewall.openmodem_dns_redirect'
			method:      'POST'
			url:         '${d.base_url}/cgi-bin/luci/rpc/uci'
			path:        'uci'
			config_info: {
				'name':      'OpenModem-Force-FamilyShield-DNS'
				'src':       'lan'
				'src_dport': '53'
				'target':    'DNAT'
				'dest_port': '53'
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
			message:          'Simulación OpenWrt (--dry-run) lista. Ejecuta con `--apply` para confirmar en UCI.'
		}
	}
	if d.token == '' {
		return error('Debes iniciar sesión antes de aplicar cambios en OpenWrt.')
	}
	calls := [
		'{"id":3,"method":"set","params":["network","wan","peerdns","0"]}',
		'{"id":4,"method":"set","params":["network","wan","dns",${v4_list}]}',
		'{"id":5,"method":"set","params":["network","wan6","peerdns","0"]}',
		'{"id":6,"method":"set","params":["network","wan6","dns",${v6_list}]}',
		'{"id":7,"method":"commit","params":["network"]}',
	]
	for payload in calls {
		d.rpc_raw('uci', payload)!
	}
	return DnsApplyResult{
		driver_id:        d.driver_id()
		gateway:          d.gateway
		profile_id:       profile.id
		dry_run:          false
		applied:          true
		planned_requests: planned
		message:          'DNS actualizado en OpenWrt UCI (network.wan y network.wan6). Ejecuta `openmodem check`.'
	}
}

pub fn (mut d OpenWrtLuciDriver) backup_config(output_path string) !string {
	return error('Para respaldos OpenWrt usa `sysupgrade -b ${output_path}` vía SSH.')
}

pub fn (mut d OpenWrtLuciDriver) logout() {
	d.token = ''
}
