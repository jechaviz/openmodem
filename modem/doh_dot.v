module modem

import encoding.base64
import net.http
import rand
import time

pub struct CaptivePortalStatus {
pub:
	state       string // 'online_clear', 'captive_portal_required', 'offline_or_blocked'
	http_status int
	portal_url  string
	latency_ms  f64
	error_msg   string
}

// encode_base64url_nopad encodes a raw DNS wire query per RFC 8484 Section 4.1 (GET ?dns=).
pub fn encode_base64url_nopad(data []u8) string {
	return base64.url_encode(data).trim_right('=')
}

// query_doh_raw sends a raw RFC 1035 wire query to a DNS-over-HTTPS endpoint (RFC 8484 POST)
// and returns the raw RFC 1035 wire response bytes.
pub fn query_doh_raw(doh_url string, query_wire []u8, timeout_ms int) !([]u8, f64) {
	if doh_url.trim_space() == '' {
		return error('URL DoH vacía')
	}
	sw := time.new_stopwatch()
	dur := i64(timeout_ms) * time.millisecond
	mut hdr := http.new_header_from_map({
		http.CommonHeader.content_type: 'application/dns-message'
		http.CommonHeader.accept:       'application/dns-message'
		http.CommonHeader.user_agent:   'OpenModem/0.2 (+https://github.com/jechaviz/openmodem)'
	})
	resp := http.fetch(http.FetchConfig{
		url:                doh_url
		method:             .post
		header:             hdr
		data:               query_wire.bytestr()
		read_timeout:       dur
		write_timeout:      dur
		validate:           true
		allow_redirect:     true
		max_retries:        1
		stop_copying_limit: 65536
	})!
	ms := f64(int(f64(sw.elapsed().microseconds()) / 10.0)) / 100.0
	if resp.status_code != 200 {
		return error('DoH HTTP ${resp.status_code} en ${doh_url}')
	}
	raw := resp.body.bytes()
	if raw.len < 12 {
		return error('Respuesta DoH truncada (< 12 bytes)')
	}
	return raw, ms
}

// query_doh resolves a domain over DNS-over-HTTPS (RFC 8484) bypassing ISP UDP/53 proxies.
pub fn query_doh(doh_url string, domain string, qtype u16, timeout_ms int) DnsQueryResult {
	qname := qtype_name(qtype)
	txid := u16(rand.u32() & 0xffff)
	pkt := build_dns_query(domain, qtype, txid) or {
		return DnsQueryResult{
			server:    doh_url
			domain:    domain
			qtype:     qname
			ok:        false
			rcode:     -1
			error_msg: err.msg()
		}
	}
	raw, ms := query_doh_raw(doh_url, pkt, timeout_ms) or {
		return DnsQueryResult{
			server:    doh_url
			domain:    domain
			qtype:     qname
			ok:        false
			rcode:     -1
			error_msg: err.msg()
		}
	}
	rcode, answers := parse_dns_response(raw, txid) or {
		return DnsQueryResult{
			server:     doh_url
			domain:     domain
			qtype:      qname
			ok:         false
			rcode:      -1
			latency_ms: ms
			error_msg:  err.msg()
		}
	}
	return DnsQueryResult{
		server:     doh_url
		domain:     domain
		qtype:      qname
		ok:         rcode == 0
		rcode:      rcode
		answers:    answers
		latency_ms: ms
	}
}

// classify_captive_http_status maps a connectivity check HTTP response into formal portal states.
pub fn classify_captive_http_status(status_code int, location string) string {
	if status_code == 204 {
		return 'online_clear'
	}
	if status_code in [200, 301, 302, 303, 307, 308] {
		if location != '' || status_code == 200 {
			return 'captive_portal_required'
		}
	}
	return 'offline_or_blocked'
}

// detect_captive_portal probes standard HTTP 204 endpoint (RFC 8910 / Android generate_204)
// without following redirects so captive portals on hotel/school Wi-Fi are detected cleanly.
pub fn detect_captive_portal(timeout_ms int) CaptivePortalStatus {
	sw := time.new_stopwatch()
	resp := raw_tcp_http_once('connectivitycheck.gstatic.com', 80, 'GET', '/generate_204',
		map[string]string{}, map[string]string{}, '', timeout_ms, 8192) or {
		ms := f64(int(f64(sw.elapsed().microseconds()) / 10.0)) / 100.0
		return CaptivePortalStatus{
			state:      'offline_or_blocked'
			latency_ms: ms
			error_msg:  err.msg()
		}
	}
	ms := f64(int(f64(sw.elapsed().microseconds()) / 10.0)) / 100.0
	loc := resp.headers['location'] or { '' }
	return CaptivePortalStatus{
		state:       classify_captive_http_status(resp.status_code, loc)
		http_status: resp.status_code
		portal_url:  loc
		latency_ms:  ms
	}
}
