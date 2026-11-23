module modem

import net
import net.http
import strings
import time

pub struct TolerantHttpResp {
pub:
	status_code int
	headers     map[string]string
	cookies     map[string]string
	body        string
}

fn parse_http_url(raw_url string) !(string, string, int, string) {
	mut scheme := 'http'
	mut rest := raw_url.trim_space()
	if rest.starts_with('https://') {
		scheme = 'https'
		rest = rest[8..]
	} else if rest.starts_with('http://') {
		scheme = 'http'
		rest = rest[7..]
	}
	slash := rest.index('/') or { -1 }
	host_port := if slash >= 0 { rest[..slash] } else { rest }
	path := if slash >= 0 { rest[slash..] } else { '/' }
	mut host := host_port
	mut port := if scheme == 'https' { 443 } else { 80 }
	if host_port.starts_with('[') && host_port.contains(']:') {
		host = host_port[1..].all_before(']:')
		port = host_port.all_after(']:').int()
	} else if host_port.contains(':') && !host_port.starts_with('[') {
		host = host_port.all_before(':')
		port = host_port.all_after(':').int()
	}
	return scheme, host, port, path
}

fn decode_chunked_body(raw string) string {
	mut out := strings.new_builder(raw.len)
	mut pos := 0
	for pos < raw.len {
		nl := raw.index_after('\r\n', pos) or { break }
		size_hex := raw[pos..nl].all_before(';').trim_space()
		chunk_len := ('0x' + size_hex).int()
		pos = nl + 2
		if chunk_len <= 0 || pos + chunk_len > raw.len {
			break
		}
		out.write_string(raw[pos..pos + chunk_len])
		pos += chunk_len
		if pos + 2 <= raw.len && raw[pos..pos + 2] == '\r\n' {
			pos += 2
		}
	}
	return out.str()
}

// parse_tolerant_http parses raw HTTP/1.x responses from quirky embedded modem web servers
// (including non-RFC headers with trailing whitespace before ':', such as Sagemcom's
// `Access-Control-Allow-Headers : X-Requested-With`).
pub fn parse_tolerant_http(raw string) !TolerantHttpResp {
	mut sep := raw.index('\r\n\r\n') or { -1 }
	mut sep_len := 4
	if sep < 0 {
		sep = raw.index('\n\n') or { -1 }
		sep_len = 2
	}
	if sep < 0 {
		return error('Respuesta HTTP sin separador de cabeceras')
	}
	head := raw[..sep]
	mut body := raw[sep + sep_len..]
	lines := head.split_into_lines()
	if lines.len == 0 {
		return error('Línea de estado HTTP vacía')
	}
	status_parts := lines[0].trim_space().fields()
	if status_parts.len < 2 {
		return error('Línea de estado HTTP inválida: ${lines[0]}')
	}
	status_code := status_parts[1].int()

	mut headers := map[string]string{}
	mut cookies := map[string]string{}
	for line in lines[1..] {
		colon := line.index(':') or { continue }
		key := line[..colon].trim_space().to_lower()
		val := line[colon + 1..].trim_space()
		if key == '' {
			continue
		}
		if key == 'set-cookie' {
			pair := val.all_before(';').trim_space()
			eq := pair.index('=') or { -1 }
			if eq > 0 {
				ck_name := pair[..eq].trim_space()
				ck_val := pair[eq + 1..].trim_space()
				cookies[ck_name] = ck_val
			}
			if prev := headers['set-cookie'] {
				headers['set-cookie'] = '${prev}; ${pair}'
			} else {
				headers['set-cookie'] = pair
			}
		} else {
			headers[key] = val
		}
	}

	if (headers['transfer-encoding'] or { '' }).to_lower().contains('chunked') {
		body = decode_chunked_body(body)
	}
	return TolerantHttpResp{
		status_code: status_code
		headers:     headers
		cookies:     cookies
		body:        body
	}
}

fn find_header_end(buf []u8) (int, int) {
	for i := 0; i + 3 < buf.len; i++ {
		if buf[i] == `\r` && buf[i + 1] == `\n` && buf[i + 2] == `\r` && buf[i + 3] == `\n` {
			return i, 4
		}
	}
	for i := 0; i + 1 < buf.len; i++ {
		if buf[i] == `\n` && buf[i + 1] == `\n` {
			return i, 2
		}
	}
	return -1, 0
}

fn parse_content_length(header_bytes []u8) int {
	for line in header_bytes.bytestr().split_into_lines() {
		colon := line.index(':') or { continue }
		if line[..colon].trim_space().to_lower() == 'content-length' {
			v := line[colon + 1..].trim_space().int()
			if v >= 0 {
				return v
			}
		}
	}
	return -1
}

fn raw_tcp_http_once(host string, port int, method string, path string, headers map[string]string, cookies map[string]string, body string, timeout_ms int, max_bytes int) !TolerantHttpResp {
	addr := if host.contains(':') && !host.starts_with('[') {
		'[${host}]:${port}'
	} else {
		'${host}:${port}'
	}
	dur := i64(timeout_ms) * time.millisecond
	mut conn := net.dial_tcp(addr)!
	defer {
		conn.close() or {}
	}
	conn.set_read_timeout(dur)
	conn.set_write_timeout(dur)

	mut sb := strings.new_builder(512 + body.len)
	sb.write_string('${method} ${path} HTTP/1.1\r\n')
	sb.write_string('Host: ${host}\r\n')
	sb.write_string('User-Agent: OpenModem/0.1 (+https://github.com/jechaviz/openmodem)\r\n')
	sb.write_string('Accept: */*\r\n')
	sb.write_string('Connection: close\r\n')
	for k, v in headers {
		sb.write_string('${k}: ${v}\r\n')
	}
	if cookies.len > 0 {
		mut ck_parts := []string{cap: cookies.len}
		for k, v in cookies {
			ck_parts << '${k}=${v}'
		}
		sb.write_string('Cookie: ${ck_parts.join('; ')}\r\n')
	}
	if body.len > 0 || method == 'POST' {
		sb.write_string('Content-Length: ${body.len}\r\n')
	}
	sb.write_string('\r\n')
	if body.len > 0 {
		sb.write_string(body)
	}
	conn.write_string(sb.str())!

	mut acc := []u8{cap: 16384}
	mut chunk := []u8{len: 8192}
	mut header_end := -1
	mut body_start := -1
	mut content_len := -1
	for acc.len < max_bytes {
		n := conn.read(mut chunk) or { break }
		if n <= 0 {
			break
		}
		acc << chunk[..n]
		if header_end < 0 {
			hend, slen := find_header_end(acc)
			if hend >= 0 {
				header_end = hend
				body_start = hend + slen
				if method == 'HEAD' {
					break
				}
				content_len = parse_content_length(acc[..hend])
			}
		}
		if body_start >= 0 && content_len >= 0 && acc.len - body_start >= content_len {
			break
		}
	}
	return parse_tolerant_http(acc.bytestr())
}

// tolerant_http_request performs an HTTP/HTTPS request resilient to non-strict embedded modem headers.
pub fn tolerant_http_request(url string, method string, headers map[string]string, cookies map[string]string, body string, timeout_ms int, max_bytes int) !TolerantHttpResp {
	scheme, host, port, path := parse_http_url(url)!
	if scheme == 'https' {
		dur := i64(timeout_ms) * time.millisecond
		mut hdr := http.Header{}
		for k, v in headers {
			hdr.add_custom(k, v) or {}
		}
		m := match method.to_upper() {
			'POST' { http.Method.post }
			'HEAD' { http.Method.head }
			else { http.Method.get }
		}
		resp := http.fetch(http.FetchConfig{
			url:                url
			method:             m
			header:             hdr
			data:               body
			cookies:            cookies.clone()
			read_timeout:       dur
			write_timeout:      dur
			validate:           false
			allow_redirect:     true
			max_retries:        1
			stop_copying_limit: max_bytes
		})!
		mut hmap := map[string]string{}
		if srv := resp.header.get(.server) {
			hmap['server'] = srv
		}
		if csrf := resp.header.get_custom('X-CSRF-Protection') {
			hmap['x-csrf-protection'] = csrf
		}
		if xcsrf := resp.header.get_custom('X-Csrf-Token') {
			hmap['x-csrf-token'] = xcsrf
		}
		mut cks := map[string]string{}
		mut ck_strs := []string{}
		for ck in resp.cookies() {
			cks[ck.name] = ck.value
			ck_strs << '${ck.name}=${ck.value}'
		}
		if ck_strs.len > 0 {
			hmap['set-cookie'] = ck_strs.join('; ')
		}
		return TolerantHttpResp{
			status_code: resp.status_code
			headers:     hmap
			cookies:     cks
			body:        resp.body
		}
	}

	mut cur_path := path
	mut cur_method := method.to_upper()
	mut cur_body := body
	mut cur_cookies := cookies.clone()
	for _ in 0 .. 4 {
		resp := raw_tcp_http_once(host, port, cur_method, cur_path, headers, cur_cookies, cur_body,
			timeout_ms, max_bytes)!
		for k, v in resp.cookies {
			cur_cookies[k] = v
		}
		if resp.status_code in [301, 302, 303] {
			loc := resp.headers['location'] or { '' }
			if loc != '' {
				if loc.starts_with('http://') || loc.starts_with('https://') {
					_, _, _, next_path := parse_http_url(loc)!
					cur_path = next_path
				} else if loc.starts_with('/') {
					cur_path = loc
				} else {
					cur_path = '/${loc}'
				}
				cur_method = 'GET'
				cur_body = ''
				continue
			}
		}
		mut merged_headers := resp.headers.clone()
		if cur_cookies.len > 0 {
			mut parts := []string{cap: cur_cookies.len}
			for k, v in cur_cookies {
				parts << '${k}=${v}'
			}
			merged_headers['set-cookie'] = parts.join('; ')
		}
		return TolerantHttpResp{
			status_code: resp.status_code
			headers:     merged_headers
			cookies:     cur_cookies
			body:        resp.body
		}
	}
	return error('Demasiadas redirecciones HTTP en ${url}')
}
