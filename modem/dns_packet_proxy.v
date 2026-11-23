module modem

import net
import strings
import time

pub struct IpDnsPacket {
pub:
	ip_version  u8 // 4 or 6
	src_ip      []u8
	dst_ip      []u8
	src_port    u16
	dst_port    u16
	dns_payload []u8
}

// internet_checksum computes RFC 1071 16-bit one's complement checksum.
pub fn internet_checksum(data []u8) u16 {
	mut sum := u32(0)
	mut i := 0
	for i + 1 < data.len {
		sum += (u32(data[i]) << 8) | u32(data[i + 1])
		i += 2
	}
	if i < data.len {
		sum += u32(data[i]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return u16(~sum & 0xffff)
}

fn udp_checksum_ipv4(src_ip []u8, dst_ip []u8, udp_seg []u8) u16 {
	mut sum := u32(0)
	// Pseudo-header: src(4) + dst(4) + zero(1) + proto=17(1) + udp_len(2)
	sum += (u32(src_ip[0]) << 8) | u32(src_ip[1])
	sum += (u32(src_ip[2]) << 8) | u32(src_ip[3])
	sum += (u32(dst_ip[0]) << 8) | u32(dst_ip[1])
	sum += (u32(dst_ip[2]) << 8) | u32(dst_ip[3])
	sum += u32(17)
	sum += u32(udp_seg.len)
	mut i := 0
	for i + 1 < udp_seg.len {
		sum += (u32(udp_seg[i]) << 8) | u32(udp_seg[i + 1])
		i += 2
	}
	if i < udp_seg.len {
		sum += u32(udp_seg[i]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	res := u16(~sum & 0xffff)
	return if res == 0 { u16(0xffff) } else { res }
}

fn udp_checksum_ipv6(src_ip []u8, dst_ip []u8, udp_seg []u8) u16 {
	mut sum := u32(0)
	// RFC 2460 pseudo-header: src(16) + dst(16) + udp_len(4) + zero(3) + next_hdr=17(1)
	for i := 0; i < 16; i += 2 {
		sum += (u32(src_ip[i]) << 8) | u32(src_ip[i + 1])
		sum += (u32(dst_ip[i]) << 8) | u32(dst_ip[i + 1])
	}
	ulen := u32(udp_seg.len)
	sum += (ulen >> 16) & 0xffff
	sum += ulen & 0xffff
	sum += u32(17)
	mut i := 0
	for i + 1 < udp_seg.len {
		sum += (u32(udp_seg[i]) << 8) | u32(udp_seg[i + 1])
		i += 2
	}
	if i < udp_seg.len {
		sum += u32(udp_seg[i]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	res := u16(~sum & 0xffff)
	return if res == 0 { u16(0xffff) } else { res }
}

// extract_dns_from_ip_packet parses a raw TUN IPv4 or IPv6 UDP/53 packet and extracts the DNS wire query.
pub fn extract_dns_from_ip_packet(pkt []u8) !IpDnsPacket {
	if pkt.len < 28 {
		return error('Paquete IP demasiado corto (${pkt.len}B)')
	}
	ver := pkt[0] >> 4
	if ver == 4 {
		ihl := int(pkt[0] & 0x0f) * 4
		if ihl < 20 || pkt.len < ihl + 8 {
			return error('Cabecera IPv4 inválida (IHL=${ihl})')
		}
		proto := pkt[9]
		if proto != 17 {
			return error('Paquete IPv4 no es UDP (proto=${proto})')
		}
		src_ip := pkt[12..16].clone()
		dst_ip := pkt[16..20].clone()
		src_port := (u16(pkt[ihl]) << 8) | u16(pkt[ihl + 1])
		dst_port := (u16(pkt[ihl + 2]) << 8) | u16(pkt[ihl + 3])
		udp_len := int((u16(pkt[ihl + 4]) << 8) | u16(pkt[ihl + 5]))
		if dst_port != 53 {
			return error('Puerto destino UDP=${dst_port} (no es DNS/53)')
		}
		if udp_len < 20 || ihl + udp_len > pkt.len {
			return error('Longitud UDP inválida (${udp_len})')
		}
		return IpDnsPacket{
			ip_version:  4
			src_ip:      src_ip
			dst_ip:      dst_ip
			src_port:    src_port
			dst_port:    dst_port
			dns_payload: pkt[ihl + 8..ihl + udp_len].clone()
		}
	}
	if ver == 6 {
		if pkt.len < 48 {
			return error('Paquete IPv6 demasiado corto (${pkt.len}B)')
		}
		next_hdr := pkt[6]
		if next_hdr != 17 {
			return error('Paquete IPv6 no es UDP directo (next_hdr=${next_hdr})')
		}
		src_ip := pkt[8..24].clone()
		dst_ip := pkt[24..40].clone()
		src_port := (u16(pkt[40]) << 8) | u16(pkt[41])
		dst_port := (u16(pkt[42]) << 8) | u16(pkt[43])
		udp_len := int((u16(pkt[44]) << 8) | u16(pkt[45]))
		if dst_port != 53 {
			return error('Puerto destino UDP IPv6=${dst_port} (no es DNS/53)')
		}
		if udp_len < 20 || 40 + udp_len > pkt.len {
			return error('Longitud UDP IPv6 inválida (${udp_len})')
		}
		return IpDnsPacket{
			ip_version:  6
			src_ip:      src_ip
			dst_ip:      dst_ip
			src_port:    src_port
			dst_port:    dst_port
			dns_payload: pkt[48..40 + udp_len].clone()
		}
	}
	return error('Versión IP no soportada: ${ver}')
}

// build_dns_ip_reply builds a valid IPv4 or IPv6 UDP reply packet swapping src/dst IP & ports
// with exact RFC 1071 / RFC 2460 checksums, ready to inject directly back into a TUN interface.
pub fn build_dns_ip_reply(req IpDnsPacket, dns_reply []u8) ![]u8 {
	if dns_reply.len < 12 || dns_reply.len > 4000 {
		return error('Tamaño de respuesta DNS inválido (${dns_reply.len}B)')
	}
	udp_len := 8 + dns_reply.len
	mut udp := []u8{len: udp_len}
	// Swap ports: src=req.dst_port (53), dst=req.src_port
	udp[0] = u8(req.dst_port >> 8)
	udp[1] = u8(req.dst_port & 0xff)
	udp[2] = u8(req.src_port >> 8)
	udp[3] = u8(req.src_port & 0xff)
	udp[4] = u8(udp_len >> 8)
	udp[5] = u8(udp_len & 0xff)
	udp[6] = 0
	udp[7] = 0
	for i, b in dns_reply {
		udp[8 + i] = b
	}

	if req.ip_version == 4 {
		total_len := 20 + udp_len
		mut out := []u8{len: total_len}
		out[0] = 0x45 // IPv4, IHL=5 (20 bytes)
		out[1] = 0x00
		out[2] = u8(total_len >> 8)
		out[3] = u8(total_len & 0xff)
		out[4] = 0x00
		out[5] = 0x00
		out[6] = 0x40 // Don't Fragment
		out[7] = 0x00
		out[8] = 64 // TTL
		out[9] = 17 // UDP
		// Swap IPs: src=req.dst_ip, dst=req.src_ip
		for i in 0 .. 4 {
			out[12 + i] = req.dst_ip[i]
			out[16 + i] = req.src_ip[i]
		}
		ip_csum := internet_checksum(out[..20])
		out[10] = u8(ip_csum >> 8)
		out[11] = u8(ip_csum & 0xff)

		u_csum := udp_checksum_ipv4(req.dst_ip, req.src_ip, udp)
		udp[6] = u8(u_csum >> 8)
		udp[7] = u8(u_csum & 0xff)
		for i, b in udp {
			out[20 + i] = b
		}
		return out
	}
	if req.ip_version == 6 {
		total_len := 40 + udp_len
		mut out := []u8{len: total_len}
		out[0] = 0x60 // IPv6
		out[4] = u8(udp_len >> 8)
		out[5] = u8(udp_len & 0xff)
		out[6] = 17 // Next Header = UDP
		out[7] = 64 // Hop Limit
		for i in 0 .. 16 {
			out[8 + i] = req.dst_ip[i]
			out[24 + i] = req.src_ip[i]
		}
		u_csum := udp_checksum_ipv6(req.dst_ip, req.src_ip, udp)
		udp[6] = u8(u_csum >> 8)
		udp[7] = u8(u_csum & 0xff)
		for i, b in udp {
			out[40 + i] = b
		}
		return out
	}
	return error('Versión IP no soportada: ${req.ip_version}')
}

// extract_question_key extracts a canonical "<lower_qname>:<qtype>" key from an RFC 1035 query.
pub fn extract_question_key(wire []u8) string {
	if wire.len < 17 {
		return ''
	}
	mut off := 12
	mut sb := strings.new_builder(64)
	for off < wire.len {
		llen := int(wire[off])
		off++
		if llen == 0 {
			break
		}
		if (llen & 0xc0) != 0 || off + llen > wire.len {
			return ''
		}
		if sb.len > 0 {
			sb.write_u8(`.`)
		}
		sb.write_string(wire[off..off + llen].bytestr().to_lower())
		off += llen
	}
	if off + 2 > wire.len {
		return ''
	}
	qtype := (u16(wire[off]) << 8) | u16(wire[off + 1])
	return '${sb.str()}:${qtype}'
}

struct DnsCacheEntry {
	wire_response []u8
	expires_unix  i64
}

pub struct DnsCache {
pub:
	max_entries int = 512
pub mut:
	entries map[string]DnsCacheEntry
	hits    u64
	misses  u64
}

pub fn (mut dc DnsCache) get(query_wire []u8, now_unix i64) ?[]u8 {
	key := extract_question_key(query_wire)
	if key == '' {
		return none
	}
	if entry := dc.entries[key] {
		if entry.expires_unix > now_unix && entry.wire_response.len >= 12 && query_wire.len >= 2 {
			dc.hits++
			mut resp := entry.wire_response.clone()
			// Rewrite TXID to match caller's request
			resp[0] = query_wire[0]
			resp[1] = query_wire[1]
			return resp
		}
		dc.entries.delete(key)
	}
	dc.misses++
	return none
}

pub fn (mut dc DnsCache) put(query_wire []u8, response_wire []u8, ttl_sec i64, now_unix i64) {
	key := extract_question_key(query_wire)
	if key == '' || response_wire.len < 12 {
		return
	}
	if dc.entries.len >= dc.max_entries {
		// Evict expired entries first; if still full, drop oldest key deterministically
		mut to_del := []string{}
		for k, v in dc.entries {
			if v.expires_unix <= now_unix {
				to_del << k
			}
		}
		for k in to_del {
			dc.entries.delete(k)
		}
		if dc.entries.len >= dc.max_entries {
			for k, _ in dc.entries {
				dc.entries.delete(k)
				break
			}
		}
	}
	clamped_ttl := if ttl_sec < 30 {
		i64(30)
	} else if ttl_sec > 3600 {
		i64(3600)
	} else {
		ttl_sec
	}
	dc.entries[key] = DnsCacheEntry{
		wire_response: response_wire.clone()
		expires_unix:  now_unix + clamped_ttl
	}
}

pub struct ProxyEngine {
pub mut:
	profile    DnsProfile
	controller TransportController
	cache      DnsCache
	timeout_ms int = 3500
	force_mode string // 'auto', 'doh', 'udp'
}

pub fn new_proxy_engine(profile DnsProfile, force_mode string, timeout_ms int) ProxyEngine {
	mut ctrl := new_transport_controller(profile)
	if force_mode == 'doh' {
		ctrl.arms[int(DnsTransportKind.udp_ipv4)].enabled = false
		ctrl.arms[int(DnsTransportKind.udp_ipv6)].enabled = false
	} else if force_mode == 'udp' {
		ctrl.arms[int(DnsTransportKind.doh_https)].enabled = false
	}
	return ProxyEngine{
		profile:    profile
		controller: ctrl
		cache:      DnsCache{}
		timeout_ms: if timeout_ms > 0 { timeout_ms } else { 3500 }
		force_mode: if force_mode != '' { force_mode } else { 'auto' }
	}
}

// handle_dns_wire resolves a raw RFC 1035 query through cache + Tier-4 adaptive transport.
pub fn (mut e ProxyEngine) handle_dns_wire(query_wire []u8) !([]u8, string, f64) {
	now := time.now().unix()
	if cached := e.cache.get(query_wire, now) {
		return cached, 'cache', 0.01
	}
	resp, transport, ms := e.controller.query_raw_adaptive(query_wire, e.timeout_ms)!
	e.cache.put(query_wire, resp, 120, now)
	return resp, transport, ms
}

// handle_ip_packet processes a raw IPv4/IPv6 TUN UDP/53 packet end-to-end into a reply IP packet.
pub fn (mut e ProxyEngine) handle_ip_packet(pkt []u8) !([]u8, string, f64) {
	parsed := extract_dns_from_ip_packet(pkt)!
	dns_resp, transport, ms := e.handle_dns_wire(parsed.dns_payload)!
	ip_reply := build_dns_ip_reply(parsed, dns_resp)!
	return ip_reply, transport, ms
}

pub struct ProxyRunStats {
pub:
	listen_addr       string
	profile_id        string
	force_mode        string
	requests_handled  int
	cache_hits        u64
	cache_misses      u64
	selected_endpoint string
}

// run_local_dns_proxy starts a lightweight local UDP DNS forwarder backed by FamilyShield DoH/UDP.
// If max_requests > 0, exits cleanly after handling that many requests (ideal for smoke tests).
pub fn run_local_dns_proxy(listen_addr string, profile DnsProfile, force_mode string, max_requests int, timeout_ms int, quiet bool) !ProxyRunStats {
	mut engine := new_proxy_engine(profile, force_mode, timeout_ms)
	mut sock := net.listen_udp(listen_addr)!
	defer {
		sock.close() or {}
	}
	if !quiet {
		println('OpenModem DNS Proxy activo en udp://${listen_addr} -> ${profile.name} (modo=${engine.force_mode}, DoH=${profile.doh_url})')
	}
	mut buf := []u8{len: 4096}
	mut handled := 0
	for {
		n, peer := sock.read(mut buf) or { continue }
		if n < 12 {
			continue
		}
		q := buf[..n].clone()
		qkey := extract_question_key(q)
		resp, via, ms := engine.handle_dns_wire(q) or {
			if !quiet {
				eprintln('[proxy] error en ${qkey}: ${err.msg()}')
			}
			continue
		}
		sock.write_to(peer, resp) or {}
		handled++
		if !quiet {
			println('[proxy] #${handled} ${qkey} via=${via} (${ms} ms)')
		}
		if max_requests > 0 && handled >= max_requests {
			break
		}
	}
	sel := engine.controller.select_best()
	return ProxyRunStats{
		listen_addr:       listen_addr
		profile_id:        profile.id
		force_mode:        engine.force_mode
		requests_handled:  handled
		cache_hits:        engine.cache.hits
		cache_misses:      engine.cache.misses
		selected_endpoint: sel.endpoint
	}
}
