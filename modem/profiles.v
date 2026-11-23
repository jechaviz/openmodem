module modem

pub struct DnsTestDomain {
pub:
	domain   string
	category string
}

pub struct DnsProfile {
pub:
	id             string
	name           string
	description    string
	ipv4           []string
	ipv6           []string
	doh_url        string
	dot_host       string
	guide_url      string
	blocks_adult   bool
	blocks_malware bool
	test_domains   []DnsTestDomain
	block_ips      []string
}

pub const default_profile_id = 'opendns-familyshield'

pub fn opendns_familyshield_profile() DnsProfile {
	return DnsProfile{
		id:             'opendns-familyshield'
		name:           'OpenDNS FamilyShield'
		description:    'Filtrado automático preconfigurado de contenido para adultos, phishing y sitios maliciosos (sin cuenta requerida).'
		ipv4:           ['208.67.222.123', '208.67.220.123']
		ipv6:           ['2620:119:35::123', '2620:119:53::123']
		doh_url:        'https://doh.familyshield.opendns.com/dns-query'
		dot_host:       'familyshield.opendns.com'
		guide_url:      'https://www.opendns.com/setupguide/#familyshield'
		blocks_adult:   true
		blocks_malware: true
		test_domains:   [
			DnsTestDomain{
				domain:   'exampleadultsite.com'
				category: 'adult'
			},
			DnsTestDomain{
				domain:   'internetbadguys.com'
				category: 'phishing'
			},
		]
		block_ips:      [
			'146.112.61.106',
			'146.112.61.108',
			'146.112.61.104',
			'::ffff:146.112.61.106',
			'::ffff:146.112.61.108',
			'::ffff:146.112.61.104',
		]
	}
}

pub fn builtin_profiles() []DnsProfile {
	return [
		opendns_familyshield_profile(),
		DnsProfile{
			id:             'cloudflare-family'
			name:           'Cloudflare 1.1.1.3 (Malware + Adult)'
			description:    'Bloquea malware y contenido para adultos vía Cloudflare for Families.'
			ipv4:           ['1.1.1.3', '1.0.0.3']
			ipv6:           ['2606:4700:4700::1113', '2606:4700:4700::1003']
			doh_url:        'https://family.cloudflare-dns.com/dns-query'
			dot_host:       'family.cloudflare-dns.com'
			guide_url:      'https://developers.cloudflare.com/1.1.1.1/setup/'
			blocks_adult:   true
			blocks_malware: true
			test_domains:   [
				DnsTestDomain{
					domain:   'nudity.testcategory.com'
					category: 'adult'
				},
			]
			block_ips:      ['0.0.0.0', '::']
		},
		DnsProfile{
			id:             'adguard-family'
			name:           'AdGuard DNS Family Protection'
			description:    'Bloquea anuncios, rastreadores y contenido para adultos.'
			ipv4:           ['94.140.14.15', '94.140.15.16']
			ipv6:           ['2a10:50c0::bad1:ff', '2a10:50c0::bad2:ff']
			doh_url:        'https://family.adguard-dns.com/dns-query'
			dot_host:       'family.adguard-dns.com'
			guide_url:      'https://adguard-dns.io/en/public-dns.html'
			blocks_adult:   true
			blocks_malware: true
			test_domains:   []
			block_ips:      ['0.0.0.0', '::']
		},
		DnsProfile{
			id:             'cleanbrowsing-family'
			name:           'CleanBrowsing Family Filter'
			description:    'Bloquea contenido para adultos, proxies/VPNs y activa SafeSearch.'
			ipv4:           ['185.228.168.168', '185.228.169.168']
			ipv6:           ['2a0d:2a00:1::', '2a0d:2a00:2::']
			doh_url:        'https://doh.cleanbrowsing.org/doh/family-filter/'
			dot_host:       'family-filter-dns.cleanbrowsing.org'
			guide_url:      'https://cleanbrowsing.org/filters/'
			blocks_adult:   true
			blocks_malware: true
			test_domains:   []
			block_ips:      []
		},
	]
}

pub fn get_profile(profile_id string) !DnsProfile {
	key := profile_id.trim_space().to_lower()
	for p in builtin_profiles() {
		if p.id == key {
			return p
		}
	}
	mut names := []string{}
	for p in builtin_profiles() {
		names << p.id
	}
	return error("Perfil DNS desconocido '${profile_id}'. Disponibles: ${names.join(', ')}")
}

pub fn is_valid_ipv4(raw string) bool {
	s := raw.trim_space()
	parts := s.split('.')
	if parts.len != 4 {
		return false
	}
	for part in parts {
		if part.len == 0 || part.len > 3 {
			return false
		}
		for ch in part {
			if ch < `0` || ch > `9` {
				return false
			}
		}
		v := part.int()
		if v < 0 || v > 255 {
			return false
		}
	}
	return true
}

pub fn is_valid_ipv6(raw string) bool {
	s := raw.trim_space().all_before('%')
	if !s.contains(':') || s.len < 2 || s.len > 45 {
		return false
	}
	if s.count('::') > 1 {
		return false
	}
	for ch in s {
		ok := (ch >= `0` && ch <= `9`) || (ch >= `a` && ch <= `f`)
			|| (ch >= `A` && ch <= `F`) || ch == `:` || ch == `.`
		if !ok {
			return false
		}
	}
	return true
}

pub fn build_custom_profile(ipv4 []string, ipv6 []string, name string) !DnsProfile {
	mut clean_v4 := []string{}
	for addr in ipv4 {
		t := addr.trim_space()
		if t == '' {
			continue
		}
		if !is_valid_ipv4(t) {
			return error("Dirección IPv4 inválida: '${t}'")
		}
		clean_v4 << t
	}
	mut clean_v6 := []string{}
	for addr in ipv6 {
		t := addr.trim_space()
		if t == '' {
			continue
		}
		if !is_valid_ipv6(t) {
			return error("Dirección IPv6 inválida: '${t}'")
		}
		clean_v6 << t
	}
	if clean_v4.len == 0 && clean_v6.len == 0 {
		return error('Debes indicar al menos un servidor DNS IPv4 o IPv6.')
	}
	return DnsProfile{
		id:             'custom'
		name:           if name.trim_space() != '' { name.trim_space() } else { 'Custom DNS' }
		description:    'Perfil DNS personalizado proporcionado por el usuario.'
		ipv4:           clean_v4
		ipv6:           clean_v6
		guide_url:      'https://www.opendns.com/setupguide/#familyshield'
		blocks_adult:   false
		blocks_malware: false
	}
}
