module modem

import net
import time

pub struct UpnpDeviceInfo {
pub:
	location          string
	server            string
	usn               string
	friendly_name     string
	manufacturer      string
	model_name        string
	model_number      string
	model_description string
	presentation_url  string
	services          []string
}

pub struct SsdpDiscoveryReport {
pub:
	gateway      string
	devices      []UpnpDeviceInfo
	raw_hits     int
	elapsed_ms   f64
	error_msg    string
}

fn xml_tag_value(xml string, tag string) string {
	open := '<${tag}>'
	close := '</${tag}>'
	start := xml.index(open) or { return '' }
	rest := xml[start + open.len..]
	end := rest.index(close) or { return '' }
	return rest[..end].trim_space()
}

fn xml_all_tag_values(xml string, tag string) []string {
	open := '<${tag}>'
	close := '</${tag}>'
	mut out := []string{}
	mut pos := 0
	for pos < xml.len {
		idx := xml.index_after(open, pos) or { break }
		val_start := idx + open.len
		end := xml.index_after(close, val_start) or { break }
		val := xml[val_start..end].trim_space()
		if val != '' && val !in out {
			out << val
		}
		pos = end + close.len
	}
	return out
}

// parse_upnp_description_xml parses an UPnP IGD rootDesc.xml body into structured device metadata.
pub fn parse_upnp_description_xml(location string, server string, usn string, xml string) UpnpDeviceInfo {
	return UpnpDeviceInfo{
		location:          location
		server:            server
		usn:               usn
		friendly_name:     xml_tag_value(xml, 'friendlyName')
		manufacturer:      xml_tag_value(xml, 'manufacturer')
		model_name:        xml_tag_value(xml, 'modelName')
		model_number:      xml_tag_value(xml, 'modelNumber')
		model_description: xml_tag_value(xml, 'modelDescription')
		presentation_url:  xml_tag_value(xml, 'presentationURL')
		services:          xml_all_tag_values(xml, 'serviceType')
	}
}

fn parse_ssdp_response_headers(raw string) (string, string, string) {
	mut loc := ''
	mut srv := ''
	mut usn := ''
	for line in raw.split_into_lines() {
		colon := line.index(':') or { continue }
		k := line[..colon].trim_space().to_lower()
		v := line[colon + 1..].trim_space()
		if k == 'location' && loc == '' {
			loc = v
		} else if k == 'server' && srv == '' {
			srv = v
		} else if k == 'usn' && usn == '' {
			usn = v
		}
	}
	return loc, srv, usn
}

// discover_upnp_igd sends a passive SSDP M-SEARCH (UDP 239.255.255.250:1900) for
// InternetGatewayDevice descriptors and fetches each discovered XML locally.
pub fn discover_upnp_igd(gateway string, timeout_ms int) SsdpDiscoveryReport {
	sw := time.new_stopwatch()
	mut sock := net.listen_udp('0.0.0.0:0') or {
		return SsdpDiscoveryReport{
			gateway:   gateway
			error_msg: err.msg()
		}
	}
	defer {
		sock.close() or {}
	}
	read_tm := if timeout_ms > 0 { timeout_ms } else { 1800 }
	sock.set_read_timeout(i64(read_tm) * time.millisecond)

	target := net.resolve_ipaddrs('239.255.255.250:1900', .ip, .udp) or {
		return SsdpDiscoveryReport{
			gateway:   gateway
			error_msg: err.msg()
		}
	}
	if target.len == 0 {
		return SsdpDiscoveryReport{
			gateway:   gateway
			error_msg: 'No se pudo resolver dirección multicast SSDP'
		}
	}

	msearch := 'M-SEARCH * HTTP/1.1\r\n' +
		'HOST: 239.255.255.250:1900\r\n' +
		'MAN: "ssdp:discover"\r\n' +
		'MX: 1\r\n' +
		'ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n'
	sock.write_to(target[0], msearch.bytes()) or {
		return SsdpDiscoveryReport{
			gateway:   gateway
			error_msg: err.msg()
		}
	}
	// Also query rootdevice for modems that only advertise upnp:rootdevice
	msearch_root := 'M-SEARCH * HTTP/1.1\r\n' +
		'HOST: 239.255.255.250:1900\r\n' +
		'MAN: "ssdp:discover"\r\n' +
		'MX: 1\r\n' +
		'ST: upnp:rootdevice\r\n\r\n'
	sock.write_to(target[0], msearch_root.bytes()) or {}

	mut seen_loc := map[string]bool{}
	mut devices := []UpnpDeviceInfo{}
	mut hits := 0
	mut buf := []u8{len: 4096}
	deadline := time.now().unix_milli() + i64(read_tm)

	for time.now().unix_milli() < deadline && hits < 12 {
		n, _ := sock.read(mut buf) or { break }
		if n <= 0 {
			break
		}
		hits++
		loc, srv, usn := parse_ssdp_response_headers(buf[..n].bytestr())
		if loc == '' || loc in seen_loc {
			continue
		}
		// Keep scope strictly to LAN gateway if specified
		if gateway != '' && !loc.contains(gateway) {
			continue
		}
		seen_loc[loc] = true
		resp := tolerant_http_request(loc, 'GET', map[string]string{}, map[string]string{},
			'', 2500, 131072) or {
			devices << UpnpDeviceInfo{
				location: loc
				server:   srv
				usn:      usn
			}
			continue
		}
		devices << parse_upnp_description_xml(loc, srv, usn, resp.body)
	}

	ms := f64(int(f64(sw.elapsed().microseconds()) / 10.0)) / 100.0
	return SsdpDiscoveryReport{
		gateway:    gateway
		devices:    devices
		raw_hits:   hits
		elapsed_ms: ms
	}
}
