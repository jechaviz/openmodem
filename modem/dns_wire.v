module modem

import net
import rand
import strings
import time

pub const dns_qtype_a = u16(1)
pub const dns_qtype_txt = u16(16)
pub const dns_qtype_aaaa = u16(28)
pub const dns_qclass_in = u16(1)

pub struct DnsQueryResult {
pub:
	server     string
	domain     string
	qtype      string
	ok         bool
	rcode      int
	answers    []string
	latency_ms f64
	error_msg  string
}

pub fn qtype_name(qtype u16) string {
	return match qtype {
		dns_qtype_a { 'A' }
		dns_qtype_aaaa { 'AAAA' }
		dns_qtype_txt { 'TXT' }
		else { qtype.str() }
	}
}

pub fn encode_qname(domain string) ![]u8 {
	clean := domain.trim_space().trim_right('.')
	if clean == '' {
		return [u8(0)]
	}
	mut out := []u8{cap: clean.len + 2}
	for label in clean.split('.') {
		if label.len == 0 || label.len > 63 {
			return error("Etiqueta DNS inválida: '${label}'")
		}
		out << u8(label.len)
		for b in label.bytes() {
			out << b
		}
	}
	out << u8(0)
	return out
}

pub fn build_dns_query(domain string, qtype u16, txid u16) ![]u8 {
	qname := encode_qname(domain)!
	mut pkt := []u8{cap: 12 + qname.len + 4}
	// Header: ID, Flags=0x0100 (RD=1), QDCOUNT=1, AN=0, NS=0, AR=0
	pkt << u8(txid >> 8)
	pkt << u8(txid & 0xff)
	pkt << u8(0x01)
	pkt << u8(0x00)
	pkt << u8(0x00)
	pkt << u8(0x01)
	pkt << u8(0x00)
	pkt << u8(0x00)
	pkt << u8(0x00)
	pkt << u8(0x00)
	pkt << u8(0x00)
	pkt << u8(0x00)
	pkt << qname
	pkt << u8(qtype >> 8)
	pkt << u8(qtype & 0xff)
	pkt << u8(dns_qclass_in >> 8)
	pkt << u8(dns_qclass_in & 0xff)
	return pkt
}

fn read_u16_be(buf []u8, off int) u16 {
	return (u16(buf[off]) << 8) | u16(buf[off + 1])
}

fn skip_dns_name(packet []u8, start int) !int {
	mut off := start
	mut jumps := 0
	for off < packet.len {
		b := packet[off]
		if b == 0 {
			return off + 1
		}
		if (b & 0xc0) == 0xc0 {
			if off + 1 >= packet.len {
				return error('Puntero DNS truncado')
			}
			return off + 2
		}
		off += 1 + int(b)
		jumps++
		if jumps > 128 {
			return error('Bucle de etiquetas DNS')
		}
	}
	return error('Nombre DNS truncado')
}

pub fn format_ipv6_bytes(b []u8) string {
	if b.len != 16 {
		return ''
	}
	// Detect IPv4-mapped IPv6 (::ffff:a.b.c.d) used by OpenDNS FamilyShield AAAA block responses
	mut is_v4_mapped := true
	for i in 0 .. 10 {
		if b[i] != 0 {
			is_v4_mapped = false
			break
		}
	}
	if is_v4_mapped && b[10] == 0xff && b[11] == 0xff {
		return '::ffff:${b[12]}.${b[13]}.${b[14]}.${b[15]}'
	}
	mut groups := []u16{cap: 8}
	for i := 0; i < 16; i += 2 {
		groups << read_u16_be(b, i)
	}
	// Find longest contiguous run of zeros for RFC 5952 compression
	mut best_start := -1
	mut best_len := 0
	mut cur_start := -1
	mut cur_len := 0
	for i, g in groups {
		if g == 0 {
			if cur_start == -1 {
				cur_start = i
				cur_len = 1
			} else {
				cur_len++
			}
			if cur_len > best_len {
				best_start = cur_start
				best_len = cur_len
			}
		} else {
			cur_start = -1
			cur_len = 0
		}
	}
	if best_len < 2 {
		best_start = -1
		best_len = 0
	}
	mut sb := strings.new_builder(40)
	mut i := 0
	for i < 8 {
		if i == best_start {
			sb.write_string('::')
			i += best_len
			continue
		}
		if i > 0 && !(best_start != -1 && i == best_start + best_len) {
			sb.write_u8(`:`)
		}
		sb.write_string('${groups[i]:x}')
		i++
	}
	return sb.str()
}

pub fn parse_dns_response(packet []u8, expected_txid ?u16) !(int, []string) {
	if packet.len < 12 {
		return error('Respuesta DNS truncada (< 12 bytes)')
	}
	tid := read_u16_be(packet, 0)
	if exp := expected_txid {
		if tid != exp {
			return error('ID de transacción DNS no coincide: esperado ${exp}, recibido ${tid}')
		}
	}
	flags := read_u16_be(packet, 2)
	qdcount := int(read_u16_be(packet, 4))
	ancount := int(read_u16_be(packet, 6))
	rcode := int(flags & 0x000f)

	mut off := 12
	for _ in 0 .. qdcount {
		off = skip_dns_name(packet, off)!
		if off + 4 > packet.len {
			return error('Sección de pregunta DNS truncada')
		}
		off += 4
	}

	mut answers := []string{}
	for _ in 0 .. ancount {
		off = skip_dns_name(packet, off)!
		if off + 10 > packet.len {
			break
		}
		rtype := read_u16_be(packet, off)
		rdlength := int(read_u16_be(packet, off + 8))
		off += 10
		if off + rdlength > packet.len {
			break
		}
		rdata := packet[off..off + rdlength]
		off += rdlength
		if rtype == dns_qtype_a && rdata.len == 4 {
			answers << '${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}'
		} else if rtype == dns_qtype_aaaa && rdata.len == 16 {
			answers << format_ipv6_bytes(rdata)
		} else if rtype == dns_qtype_txt {
			mut pos := 0
			mut sb := strings.new_builder(rdata.len)
			for pos < rdata.len {
				slen := int(rdata[pos])
				pos++
				if pos + slen > rdata.len {
					break
				}
				sb.write_string(rdata[pos..pos + slen].bytestr())
				pos += slen
			}
			answers << sb.str()
		}
	}
	return rcode, answers
}

fn format_udp_target(server string, port int) string {
	clean := server.trim_space()
	if clean.contains(':') && !clean.starts_with('[') {
		return '[${clean}]:${port}'
	}
	return '${clean}:${port}'
}

pub fn query_dns(server string, domain string, qtype u16, timeout_ms int) DnsQueryResult {
	qname := qtype_name(qtype)
	sw := time.new_stopwatch()
	txid := u16(rand.u32() & 0xffff)
	pkt := build_dns_query(domain, qtype, txid) or {
		return DnsQueryResult{
			server:     server
			domain:     domain
			qtype:      qname
			ok:         false
			rcode:      -1
			latency_ms: f64(sw.elapsed().microseconds()) / 1000.0
			error_msg:  err.msg()
		}
	}

	target := format_udp_target(server, 53)
	mut conn := net.dial_udp(target) or {
		return DnsQueryResult{
			server:     server
			domain:     domain
			qtype:      qname
			ok:         false
			rcode:      -1
			latency_ms: f64(sw.elapsed().microseconds()) / 1000.0
			error_msg:  err.msg()
		}
	}
	defer {
		conn.close() or {}
	}
	dur := i64(timeout_ms) * time.millisecond
	conn.set_read_timeout(dur)
	conn.set_write_timeout(dur)

	conn.write(pkt) or {
		return DnsQueryResult{
			server:     server
			domain:     domain
			qtype:      qname
			ok:         false
			rcode:      -1
			latency_ms: f64(sw.elapsed().microseconds()) / 1000.0
			error_msg:  err.msg()
		}
	}

	mut buf := []u8{len: 4096}
	n, _ := conn.read(mut buf) or {
		return DnsQueryResult{
			server:     server
			domain:     domain
			qtype:      qname
			ok:         false
			rcode:      -1
			latency_ms: f64(sw.elapsed().microseconds()) / 1000.0
			error_msg:  err.msg()
		}
	}
	rcode, answers := parse_dns_response(buf[..n], txid) or {
		return DnsQueryResult{
			server:     server
			domain:     domain
			qtype:      qname
			ok:         false
			rcode:      -1
			latency_ms: f64(sw.elapsed().microseconds()) / 1000.0
			error_msg:  err.msg()
		}
	}
	ms := f64(int(f64(sw.elapsed().microseconds()) / 10.0)) / 100.0
	return DnsQueryResult{
		server:     server
		domain:     domain
		qtype:      qname
		ok:         rcode == 0
		rcode:      rcode
		answers:    answers
		latency_ms: ms
	}
}

// resolve_system resolves a domain using the active OS resolver (IPv4 + IPv6).
pub fn resolve_system(domain string) []string {
	addrs := net.resolve_addrs_fuzzy('${domain}:80', .tcp) or { return []string{} }
	mut out := []string{}
	for a in addrs {
		raw := a.str()
		mut ip := raw
		if raw.starts_with('[') && raw.contains(']:') {
			ip = raw[1..].all_before(']:')
		} else if raw.contains(':') && raw.count(':') == 1 {
			ip = raw.all_before(':')
		}
		if ip != '' && ip !in out {
			out << ip
		}
	}
	return out
}
