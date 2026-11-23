module modem

import net
import os
import strings

pub struct BundleReceipt {
pub:
	out_dir    string
	profile_id string
	files      []string
}

// generate_apple_mobileconfig builds a valid Apple iOS 14+ / iPadOS / macOS Configuration
// Profile (.mobileconfig) that enables native system-wide encrypted DoH FamilyShield over
// both Wi-Fi and cellular networks with 1 tap and zero modem passwords.
pub fn generate_apple_mobileconfig(profile DnsProfile) string {
	doh := if profile.doh_url != '' {
		profile.doh_url
	} else {
		'https://doh.familyshield.opendns.com/dns-query'
	}
	mut addr_lines := []string{}
	for ip in profile.ipv4 {
		addr_lines << '          <string>${ip}</string>'
	}
	for ip6 in profile.ipv6 {
		addr_lines << '          <string>${ip6}</string>'
	}
	addrs_xml := addr_lines.join('\n')
	return '<?xml version="1.0" encoding="UTF-8"?>\n' +
		'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n' +
		'<plist version="1.0">\n' +
		'<dict>\n' +
		'  <key>PayloadContent</key>\n' +
		'  <array>\n' +
		'    <dict>\n' +
		'      <key>DNSSettings</key>\n' +
		'      <dict>\n' +
		'        <key>DNSProtocol</key>\n' +
		'        <string>HTTPS</string>\n' +
		'        <key>ServerAddresses</key>\n' +
		'        <array>\n' +
		'${addrs_xml}\n' +
		'        </array>\n' +
		'        <key>ServerURL</key>\n' +
		'        <string>${doh}</string>\n' +
		'      </dict>\n' +
		'      <key>PayloadDescription</key>\n' +
		'      <string>Activa filtrado familiar cifrado (${profile.name}) en Wi-Fi y datos móviles.</string>\n' +
		'      <key>PayloadDisplayName</key>\n' +
		'      <string>OpenModem — ${profile.name} (DoH)</string>\n' +
		'      <key>PayloadIdentifier</key>\n' +
		'      <string>org.openmodem.dns.${profile.id}</string>\n' +
		'      <key>PayloadType</key>\n' +
		'      <string>com.apple.dnsSettings.managed</string>\n' +
		'      <key>PayloadUUID</key>\n' +
		'      <string>7F2C9E10-4D3B-4A8E-9C12-000000000123</string>\n' +
		'      <key>PayloadVersion</key>\n' +
		'      <integer>1</integer>\n' +
		'    </dict>\n' +
		'  </array>\n' +
		'  <key>PayloadDescription</key>\n' +
		'  <string>Perfil DNS cifrado generado por OpenModem para proteger iPhone, iPad y Mac sin contraseñas del módem.</string>\n' +
		'  <key>PayloadDisplayName</key>\n' +
		'  <string>Protect My Family (${profile.name})</string>\n' +
		'  <key>PayloadIdentifier</key>\n' +
		'  <string>org.openmodem.profile.${profile.id}</string>\n' +
		'  <key>PayloadOrganization</key>\n' +
		'  <string>OpenModem</string>\n' +
		'  <key>PayloadRemovalDisallowed</key>\n' +
		'  <false/>\n' +
		'  <key>PayloadType</key>\n' +
		'  <string>Configuration</string>\n' +
		'  <key>PayloadUUID</key>\n' +
		'  <string>7F2C9E10-4D3B-4A8E-9C12-000000000001</string>\n' +
		'  <key>PayloadVersion</key>\n' +
		'  <integer>1</integer>\n' +
		'</dict>\n' +
		'</plist>\n'
}

// generate_browser_doh_policy creates Chrome/Edge managed policy JSON closing DoH bypass loopholes.
pub fn generate_browser_doh_policy(profile DnsProfile) string {
	doh := if profile.doh_url != '' {
		profile.doh_url
	} else {
		'https://doh.familyshield.opendns.com/dns-query'
	}
	return '{\n' +
		'  "DnsOverHttpsMode": "secure",\n' +
		'  "DnsOverHttpsTemplates": "${doh}"\n' +
		'}\n'
}

pub fn generate_windows_browser_doh_reg(profile DnsProfile) string {
	doh := if profile.doh_url != '' {
		profile.doh_url
	} else {
		'https://doh.familyshield.opendns.com/dns-query'
	}
	return 'Windows Registry Editor Version 5.00\r\n\r\n' +
		'[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome]\r\n' +
		'"DnsOverHttpsMode"="secure"\r\n' +
		'"DnsOverHttpsTemplates"="${doh}"\r\n\r\n' +
		'[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Edge]\r\n' +
		'"DnsOverHttpsMode"="secure"\r\n' +
		'"DnsOverHttpsTemplates"="${doh}"\r\n'
}

pub fn generate_lan_onboarding_html(profile DnsProfile, host_display string) string {
	dot := if profile.dot_host != '' { profile.dot_host } else { 'familyshield.opendns.com' }
	v4 := profile.ipv4.join(', ')
	v6 := profile.ipv6.join(', ')
	return '<!doctype html><html lang="es"><head><meta charset="utf-8">' +
		'<meta name="viewport" content="width=device-width,initial-scale=1">' +
		'<title>Protect My Family — OpenModem</title>' +
		'<style>body{font-family:system-ui,sans-serif;max-width:680px;margin:24px auto;padding:0 16px;background:#0f172a;color:#e2e8f0}' +
		'.card{background:#1e293b;border-radius:14px;padding:18px;margin:14px 0;border:1px solid #334155}' +
		'a.btn,button{display:inline-block;background:#22c55e;color:#052e16;font-weight:700;padding:12px 18px;border-radius:10px;text-decoration:none;border:0;cursor:pointer;font-size:16px}' +
		'code{background:#020617;padding:3px 7px;border-radius:6px;color:#38bdf8}</style></head><body>' +
		'<h1>Protect My Family (${profile.name})</h1>' +
		'<p>Protección cifrada sin contraseñas del módem ni llamadas a soporte técnico (servidor LAN: <code>${host_display}</code>).</p>' +
		'<div class="card"><h2>iPhone / iPad / Mac (1 toque)</h2>' +
		'<p>Instala el perfil DNS cifrado nativo (funciona en Wi-Fi y 4G/5G):</p>' +
		'<a class="btn" href="/familyshield.mobileconfig">Instalar en iPhone / iPad / Mac</a>' +
		'<p><small>Después ve a Ajustes → Perfil descargado → Instalar.</small></p></div>' +
		'<div class="card"><h2>Android 9+ (10 segundos)</h2>' +
		'<p>Ve a <b>Ajustes → Red e Internet → DNS privado → Nombre de host</b> y pega:</p>' +
		'<p><code id="dot">${dot}</code> <button onclick="navigator.clipboard.writeText(\'${dot}\')">Copiar</button></p></div>' +
		'<div class="card"><h2>Smart TVs / Consolas / Otros</h2>' +
		'<p>DNS IPv4: <code>${v4}</code><br>DNS IPv6: <code>${v6}</code></p></div>' +
		'<div class="card"><h2>Verificar bloqueo</h2>' +
		'<p>Tras activar, abre <a style="color:#38bdf8" href="https://www.opendns.com/welcome/">opendns.com/welcome</a>.</p></div>' +
		'</body></html>'
}

// write_household_bundle writes a complete offline multi-device FamilyShield provisioning kit.
pub fn write_household_bundle(profile DnsProfile, out_dir string) !BundleReceipt {
	os.mkdir_all(out_dir)!
	mut files := []string{}

	ios_path := os.join_path(out_dir, 'openmodem-familyshield.mobileconfig')
	os.write_file(ios_path, generate_apple_mobileconfig(profile))!
	files << ios_path

	pol_path := os.join_path(out_dir, 'chrome_edge_doh_policy.json')
	os.write_file(pol_path, generate_browser_doh_policy(profile))!
	files << pol_path

	reg_path := os.join_path(out_dir, 'windows_chrome_edge_doh.reg')
	os.write_file(reg_path, generate_windows_browser_doh_reg(profile))!
	files << reg_path

	win_plan := build_local_dns_plan(profile, 'Wi-Fi', 'windows')
	win_ps := os.join_path(out_dir, 'apply_windows.ps1')
	os.write_file(win_ps, win_plan.shell_preview.join('\n') + '\n')!
	files << win_ps

	win_rb := os.join_path(out_dir, 'rollback_windows.ps1')
	os.write_file(win_rb, win_plan.rollback_commands.join('\n') + '\n')!
	files << win_rb

	html_path := os.join_path(out_dir, 'index.html')
	os.write_file(html_path, generate_lan_onboarding_html(profile, 'local'))!
	files << html_path

	return BundleReceipt{
		out_dir:    out_dir
		profile_id: profile.id
		files:      files
	}
}

fn http_reply(status string, content_type string, body string, extra_header string) string {
	mut sb := strings.new_builder(256 + body.len)
	sb.write_string('HTTP/1.1 ${status}\r\n')
	sb.write_string('Content-Type: ${content_type}\r\n')
	sb.write_string('Content-Length: ${body.len}\r\n')
	if extra_header != '' {
		sb.write_string('${extra_header}\r\n')
	}
	sb.write_string('Cache-Control: no-store\r\n')
	sb.write_string('Connection: close\r\n\r\n')
	sb.write_string(body)
	return sb.str()
}

// serve_household_kit runs a tiny zero-dependency local HTTP onboarding server on your home Wi-Fi
// so any iPhone/Android/TV can install FamilyShield in 1 tap without typing passwords.
pub fn serve_household_kit(bind_addr string, profile DnsProfile, max_hits int, quiet bool) !int {
	snap := discover_network()
	port_str := bind_addr.all_after_last(':')
	display_ip := if snap.local_ipv4 != '' { snap.local_ipv4 } else { '127.0.0.1' }
	host_display := 'http://${display_ip}:${port_str}/'

	mut listener := net.listen_tcp(.ip, bind_addr)!
	defer {
		listener.close() or {}
	}
	if !quiet {
		dot := if profile.dot_host != '' { profile.dot_host } else { 'familyshield.opendns.com' }
		v4 := profile.ipv4.join(', ')
		println('========================================================================')
		println('   OPENMODEM HOUSEHOLD & RETREAT ONBOARDING SERVER (v0.3.0)')
		println('========================================================================')
		println('  1. Conecta los dispositivos a la red Wi-Fi del lugar.')
		println('  2. En el navegador de cualquier teléfono o laptop, abre:')
		println('     -> ${host_display}')
		println('  3. iPhone / iPad / Mac : Instala el perfil DoH en 1 toque.')
		println('  4. Android             : Copia el host DoT (${dot}).')
		println('  5. Smart TVs / Consolas: Asigna los DNS (${v4}).')
		println('========================================================================')
		println('Servidor escuchando en ${bind_addr} (Ctrl+C para terminar)...')
	}

	page_html := generate_lan_onboarding_html(profile, host_display)
	mobilecfg := generate_apple_mobileconfig(profile)
	mut hits := 0
	for {
		mut conn := listener.accept() or { continue }
		mut buf := []u8{len: 4096}
		n := conn.read(mut buf) or { 0 }
		req_line := if n > 0 { buf[..n].bytestr().all_before('\n').trim_space() } else { '' }
		parts := req_line.fields()
		req_path := if parts.len >= 2 { parts[1] } else { '/' }

		resp := if req_path == '/familyshield.mobileconfig' {
			http_reply('200 OK', 'application/x-apple-aspen-config', mobilecfg,
				'Content-Disposition: attachment; filename="openmodem-familyshield.mobileconfig"')
		} else {
			http_reply('200 OK', 'text/html; charset=utf-8', page_html, '')
		}
		conn.write_string(resp) or {}
		conn.close() or {}
		hits++
		if !quiet {
			println('[serve-kit] #${hits} GET ${req_path}')
		}
		if max_hits > 0 && hits >= max_hits {
			break
		}
	}
	return hits
}
