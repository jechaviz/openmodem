module modem

import encoding.binary
import hash.crc32

fn test_sagemcom_rdkb_password_encoding_and_page_parser() {
	assert encode_rdkb_password('admin123') == 'YWRtaW4xMjM='

	sample_html := '
	<form>
		<input id="gateway_ip" value="192.168.0.1" />
		<input id="primary_dns_v4" name="primary_dns_v4" value="192.168.0.1" />
		<input id="secondary_dns_v4" name="secondary_dns_v4" value="8.8.8.8" />
		<input id="primary_dns_v6" name="primary_dns_v6" value="2001:1278::38" readonly="readonly" />
	</form>
	<script>
		var jsConfig = \'{"primary_dns_v4":"208.67.222.123"}\';
		$.ajax({ type: "POST", url: "actionHandler/ajaxSet_IP_configuration.php", data: { configInfo: jsConfig } });
	</script>'

	contract := parse_rdkb_page('local_ip_configuration.php', sample_html)
	assert contract.action_url == 'actionHandler/ajaxSet_IP_configuration.php'
	assert contract.dns_ipv4_editable
	assert !contract.dns_ipv6_editable

	state := ModemState{
		driver_id:         'sagemcom_rdkb'
		gateway:           '192.168.0.1'
		vendor:            'Sagemcom'
		dns_ipv4_editable: true
		dns_ipv6_editable: false
		endpoints:         [contract]
	}
	plans := build_sagemcom_dns_plan('http://192.168.0.1', state, opendns_familyshield_profile())
	assert plans.len == 1
	assert plans[0].config_info['primary_dns_v4'] == '208.67.222.123'
	assert plans[0].config_info['secondary_dns_v4'] == '208.67.220.123'
	assert plans[0].config_info['gateway_ip'] == '192.168.0.1'
}

fn test_synthesize_blueprint_sagemcom_rdkb() {
	probe := ProbeResult{
		gateway:           '192.168.0.1'
		scheme:            'http'
		url:               'http://192.168.0.1/'
		reachable:         true
		status_code:       200
		title:             'Sagemcom'
		csrf_header:       'OWASP CSRFP 1.0.0'
		set_cookie_header: 'PHPSESSID=abc; csrfp_token=123'
		body_excerpt:      'base64encode(utf16to8(pw)) X-Csrf-Token open(\'HEAD\', \'actionHandler/ajax_at_a_glance.php\')'
		scripts:           ['./cmn/js/comcast.js', './language/lang.js']
		forms:             ['check.php']
		mac:               '9c:24:72:66:ac:5c'
		oui_vendor:        'Sagemcom Broadband SAS'
		detected_model_token: 'FAST3890V3'
		lang_js_pages:     ['local_ip_configuration_php', 'sagemcom_network_php', 'backup_restore_php']
	}
	fp := classify_probe(probe)
	assert fp.top_driver == 'sagemcom_rdkb'
	assert fp.top_model == 'FAST3890V3'
	assert fp.supported

	bp := synthesize_blueprint(fp)
	assert bp.auth_endpoint == 'check.php'
	assert bp.password_encoding == 'base64(utf8(password))'
	assert bp.csrf_tokens.len == 3
	assert 'local_ip_configuration.php' in bp.dns_pages
	assert 'sagemcom_network.php' in bp.dns_pages
}

fn test_diff_backup_bytes_detects_crc32_trailer_and_sparse_edit() {
	mut a := '<?xml version="1.0"?><cfg><ssid>IZZI-TEST-A</ssid><dns>192.168.0.1</dns></cfg>'.bytes()
	mut b := '<?xml version="1.0"?><cfg><ssid>IZZI-TEST-B</ssid><dns>192.168.0.1</dns></cfg>'.bytes()

	crc_a := crc32.sum(a)
	crc_b := crc32.sum(b)
	mut tail_a := []u8{len: 4}
	mut tail_b := []u8{len: 4}
	binary.big_endian_put_u32(mut tail_a, crc_a)
	binary.big_endian_put_u32(mut tail_b, crc_b)
	a << tail_a
	b << tail_b

	diff := diff_backup_bytes(a, b, 'a.cfg', 'b.cfg', '', '')
	assert diff.size_delta == 0
	assert diff.changed_regions.len >= 2 // ssid byte + crc32 trailer
	mut found_crc := false
	for c in diff.checksum_candidates {
		if c.algorithm == 'trailer_crc32_be' {
			found_crc = true
		}
	}
	assert found_crc
	assert diff.file_a.magic_hits.len >= 1
	assert diff.file_a.magic_hits[0].signature == 'xml_plaintext'
}

fn test_tolerant_http_parser_handles_sagemcom_spaced_headers() {
	raw := 'HTTP/1.1 200 OK\r\n' +
		'Set-Cookie: PHPSESSID=abc123; path=/\r\n' +
		'Set-Cookie: csrfp_token=deadbeef; path=/\r\n' +
		'X-CSRF-Protection: OWASP CSRFP 1.0.0\r\n' +
		'Access-Control-Allow-Headers : X-Requested-With\r\n' +
		'Access-Control-Allow-Credentials : true\r\n' +
		'Server: Broadband Router Server\r\n' +
		'\r\n' +
		'<html><head><title>Sagemcom</title></head></html>'
	resp := parse_tolerant_http(raw) or { panic(err) }
	assert resp.status_code == 200
	assert resp.cookies['PHPSESSID'] == 'abc123'
	assert resp.cookies['csrfp_token'] == 'deadbeef'
	assert resp.headers['access-control-allow-headers'] == 'X-Requested-With'
	assert resp.headers['x-csrf-protection'] == 'OWASP CSRFP 1.0.0'
	assert resp.body.contains('<title>Sagemcom</title>')
}
