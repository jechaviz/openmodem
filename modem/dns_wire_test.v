module modem

fn test_encode_qname_and_build_query() {
	q := encode_qname('exampleadultsite.com') or { panic(err) }
	assert q[0] == 16
	assert q[q.len - 1] == 0

	pkt := build_dns_query('myip.opendns.com', dns_qtype_a, 0x1234) or { panic(err) }
	assert pkt[0] == 0x12
	assert pkt[1] == 0x34
	assert pkt[2] == 0x01 // RD=1
	assert pkt[5] == 0x01 // QDCOUNT=1
}

fn test_parse_dns_response_a_and_aaaa_mapped_and_txt() {
	// Craft minimal A response for a.b -> 146.112.61.106
	mut resp := [
		u8(0xab), 0xcd, // ID
		0x81, 0x80, // flags: standard response, rcode=0
		0x00, 0x01, // qdcount=1
		0x00, 0x02, // ancount=2 (A + AAAA)
		0x00, 0x00, 0x00, 0x00,
		// Question: a.b
		0x01, `a`, 0x01, `b`, 0x00,
		0x00, 0x01, 0x00, 0x01,
		// Answer 1: ptr 0xc00c, A, IN, TTL=60, len=4, 146.112.61.106
		0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
		146, 112, 61, 106,
		// Answer 2: ptr 0xc00c, AAAA, IN, TTL=60, len=16, ::ffff:146.112.61.106
		0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 146, 112, 61, 106,
	]
	rcode, answers := parse_dns_response(resp, u16(0xabcd)) or { panic(err) }
	assert rcode == 0
	assert answers.len == 2
	assert answers[0] == '146.112.61.106'
	assert answers[1] == '::ffff:146.112.61.106'

	// Craft TXT response: "server m2.mex"
	txt_str := 'server m2.mex'
	mut txt_resp := [
		u8(0x00), 0x42, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, u8(txt_str.len + 1),
		u8(txt_str.len),
	]
	txt_resp << txt_str.bytes()
	r2, a2 := parse_dns_response(txt_resp, u16(0x0042)) or { panic(err) }
	assert r2 == 0
	assert a2 == ['server m2.mex']
}
