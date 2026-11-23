module modem

import compress.zlib
import crypto.sha256
import encoding.binary
import hash.crc32
import json2
import os
import vfilehash

pub struct MagicHit {
pub:
	offset     int
	offset_hex string
	signature  string
}

pub struct EntropyWindow {
pub:
	offset_hex string
	length     int
	entropy    f64
}

pub struct BackupProfile {
pub:
	path               string
	size_bytes         int
	sha256             string
	overall_entropy    f64
	entropy_profile    []EntropyWindow
	magic_hits         []MagicHit
	zlib_streams_found int
	printable_ratio    f64
	classification     string
}

pub struct ChangedRegion {
pub:
	start_hex string
	end_hex   string
	length    int
	avalanche AvalancheStats
}

pub struct ChecksumCandidate {
pub:
	algorithm string
	value_hex string
}

pub struct BackupDiffReport {
pub:
	file_a               BackupProfile
	file_b               BackupProfile
	size_delta           int
	changed_regions      []ChangedRegion
	checksum_candidates  []ChecksumCandidate
	string_diffs_added   []string
	string_diffs_removed []string
	notes                []string
}

struct MagicPattern {
	sig  []u8
	name string
}

fn magic_patterns() []MagicPattern {
	return [
		MagicPattern{
			sig:  [u8(0x1f), 0x8b, 0x08]
			name: 'gzip'
		},
		MagicPattern{
			sig:  [u8(0x78), 0x9c]
			name: 'zlib_default'
		},
		MagicPattern{
			sig:  [u8(0x78), 0xda]
			name: 'zlib_best'
		},
		MagicPattern{
			sig:  'hsqs'.bytes()
			name: 'squashfs_le'
		},
		MagicPattern{
			sig:  'sqsh'.bytes()
			name: 'squashfs_be'
		},
		MagicPattern{
			sig:  'UBI#'.bytes()
			name: 'ubi_erase_header'
		},
		MagicPattern{
			sig:  'Salted__'.bytes()
			name: 'openssl_salted_cipher'
		},
		MagicPattern{
			sig:  [u8(0x04), 0x03, 0x02, 0x01]
			name: 'zte_config_bin_v2'
		},
		MagicPattern{
			sig:  '6g\x00'.bytes()
			name: 'broadcom_bcm2_cfg_hint'
		},
		MagicPattern{
			sig:  '<?xml'.bytes()
			name: 'xml_plaintext'
		},
		MagicPattern{
			sig:  '-----BEGIN '.bytes()
			name: 'pem_container'
		},
	]
}

fn find_bytes(haystack []u8, needle []u8, start int) int {
	if needle.len == 0 || start + needle.len > haystack.len {
		return -1
	}
	limit := haystack.len - needle.len
	for i := start; i <= limit; i++ {
		mut ok := true
		for j in 0 .. needle.len {
			if haystack[i + j] != needle[j] {
				ok = false
				break
			}
		}
		if ok {
			return i
		}
	}
	return -1
}

fn scan_magic(data []u8, max_hits int) []MagicHit {
	mut hits := []MagicHit{}
	for pat in magic_patterns() {
		mut pos := 0
		for hits.len < max_hits {
			idx := find_bytes(data, pat.sig, pos)
			if idx < 0 {
				break
			}
			hits << MagicHit{
				offset:     idx
				offset_hex: '0x${idx:x}'
				signature:  pat.name
			}
			pos = idx + pat.sig.len
		}
	}
	hits.sort(a.offset < b.offset)
	return hits
}

fn count_valid_zlib(data []u8) int {
	mut count := 0
	mut checked := 0
	headers := [[u8(0x78), 0x9c], [u8(0x78), 0xda]]
	for hdr in headers {
		mut pos := 0
		for checked < 16 {
			idx := find_bytes(data, hdr, pos)
			if idx < 0 {
				break
			}
			checked++
			end := if idx + 65536 < data.len { idx + 65536 } else { data.len }
			out := zlib.decompress(data[idx..end]) or { []u8{} }
			if out.len > 8 {
				count++
			}
			pos = idx + 2
		}
	}
	return count
}

pub fn inspect_backup_bytes(data []u8, label string, precomputed_sha string) BackupProfile {
	overall_h := byte_shannon_entropy(data)
	mut printable := 0
	for b in data {
		if (b >= 32 && b <= 126) || b == 9 || b == 10 || b == 13 {
			printable++
		}
	}
	ratio := if data.len > 0 { f64(printable) / f64(data.len) } else { 0.0 }

	step := if data.len / 32 > 512 { data.len / 32 } else { 512 }
	mut windows := []EntropyWindow{}
	for off := 0; off < data.len; off += step {
		end := if off + step < data.len { off + step } else { data.len }
		chunk := data[off..end]
		windows << EntropyWindow{
			offset_hex: '0x${off:x}'
			length:     chunk.len
			entropy:    byte_shannon_entropy(chunk)
		}
	}

	magic := scan_magic(data, 24)
	zcount := count_valid_zlib(data)
	mut has_container := zcount > 0
	for h in magic {
		if h.signature in ['gzip', 'squashfs_le', 'squashfs_be'] {
			has_container = true
		}
	}

	kind := if ratio > 0.85 {
		'plaintext_structured'
	} else if has_container {
		'compressed_or_container'
	} else if overall_h >= 7.6 {
		'encrypted_or_high_entropy'
	} else {
		'binary_structured'
	}

	digest := if precomputed_sha != '' { precomputed_sha } else { sha256.hexhash(data.bytestr()) }
	return BackupProfile{
		path:               label
		size_bytes:         data.len
		sha256:             digest
		overall_entropy:    overall_h
		entropy_profile:    windows
		magic_hits:         magic
		zlib_streams_found: zcount
		printable_ratio:    round4(ratio)
		classification:     kind
	}
}

fn check_standard_checksums(data []u8) []ChecksumCandidate {
	mut out := []ChecksumCandidate{}
	if data.len < 16 {
		return out
	}
	trailer_crc := crc32.sum(data[..data.len - 4])
	if binary.big_endian_u32(data[data.len - 4..]) == trailer_crc {
		out << ChecksumCandidate{
			algorithm: 'trailer_crc32_be'
			value_hex: '0x${trailer_crc:08x}'
		}
	}
	if binary.little_endian_u32(data[data.len - 4..]) == trailer_crc {
		out << ChecksumCandidate{
			algorithm: 'trailer_crc32_le'
			value_hex: '0x${trailer_crc:08x}'
		}
	}
	header_crc := crc32.sum(data[4..])
	if binary.big_endian_u32(data[..4]) == header_crc {
		out << ChecksumCandidate{
			algorithm: 'header_crc32_be'
			value_hex: '0x${header_crc:08x}'
		}
	}
	if binary.little_endian_u32(data[..4]) == header_crc {
		out << ChecksumCandidate{
			algorithm: 'header_crc32_le'
			value_hex: '0x${header_crc:08x}'
		}
	}
	return out
}

fn extract_ascii_strings(data []u8, min_len int) map[string]bool {
	mut out := map[string]bool{}
	mut start := -1
	for i, b in data {
		if b >= 32 && b <= 126 {
			if start == -1 {
				start = i
			}
		} else {
			if start != -1 && i - start >= min_len && out.len < 2000 {
				out[data[start..i].bytestr()] = true
			}
			start = -1
		}
	}
	if start != -1 && data.len - start >= min_len && out.len < 2000 {
		out[data[start..].bytestr()] = true
	}
	return out
}

pub fn diff_backup_bytes(data_a []u8, data_b []u8, label_a string, label_b string, sha_a string, sha_b string) BackupDiffReport {
	prof_a := inspect_backup_bytes(data_a, label_a, sha_a)
	prof_b := inspect_backup_bytes(data_b, label_b, sha_b)
	n := if data_a.len < data_b.len { data_a.len } else { data_b.len }

	mut spans := [][]int{}
	mut i := 0
	for i < n {
		if data_a[i] != data_b[i] {
			start := i
			for i < n && data_a[i] != data_b[i] {
				i++
			}
			end := i
			if spans.len > 0 && start - spans[spans.len - 1][1] <= 16 {
				spans[spans.len - 1][1] = end
			} else {
				spans << [start, end]
			}
		} else {
			i++
		}
	}

	mut regions := []ChangedRegion{}
	limit := if spans.len < 32 { spans.len } else { 32 }
	for idx in 0 .. limit {
		s := spans[idx][0]
		e := spans[idx][1]
		regions << ChangedRegion{
			start_hex: '0x${s:x}'
			end_hex:   '0x${e:x}'
			length:    e - s
			avalanche: avalanche_test(data_a[s..e], data_b[s..e])
		}
	}

	sa := extract_ascii_strings(data_a, 6)
	sb := extract_ascii_strings(data_b, 6)
	mut added := []string{}
	mut removed := []string{}
	for k, _ in sb {
		if k !in sa && added.len < 30 {
			added << k
		}
	}
	for k, _ in sa {
		if k !in sb && removed.len < 30 {
			removed << k
		}
	}
	added.sort()
	removed.sort()

	mut notes := []string{}
	if data_a.len != data_b.len {
		notes << 'Cambio de tamaño detectado (${data_a.len} -> ${data_b.len} bytes): probable compresión o formato variable.'
	}
	for r in regions {
		if r.avalanche.classification == 'crypto_avalanche_or_checksum' {
			notes << 'Efecto avalancha (~50% bits cambiados) en ${r.start_hex}..${r.end_hex}: región probablemente cifrada o comprimida.'
			break
		}
	}
	if regions.len == 0 && data_a.len == data_b.len {
		notes << 'Los dos respaldos son idénticos byte a byte.'
	}

	return BackupDiffReport{
		file_a:               prof_a
		file_b:               prof_b
		size_delta:           data_b.len - data_a.len
		changed_regions:      regions
		checksum_candidates:  check_standard_checksums(data_a)
		string_diffs_added:   added
		string_diffs_removed: removed
		notes:                notes
	}
}

pub fn diff_backup_files(path_a string, path_b string) !BackupDiffReport {
	sha_a := vfilehash.sha256_file_hex(path_a)!
	sha_b := vfilehash.sha256_file_hex(path_b)!
	bytes_a := os.read_bytes(path_a)!
	bytes_b := os.read_bytes(path_b)!
	return diff_backup_bytes(bytes_a, bytes_b, path_a, path_b, sha_a, sha_b)
}

pub struct ReconCaptureReport {
pub:
	network     NetworkSnapshot
	fingerprint FingerprintReport
	blueprint   ModemBlueprint
}

pub fn capture_modem_recon(gateway_override string, out_json string, timeout_ms int) !ReconCaptureReport {
	snap := discover_network()
	gw := if gateway_override != '' { gateway_override } else { snap.gateway_ipv4 }
	if gw == '' {
		return error('No se detectó puerta de enlace IPv4. Especifica `--gateway <IP>`.')
	}
	mut probe := probe_gateway(gw, snap.gateway_mac, timeout_ms)
	fp := classify_probe(probe)
	bp := synthesize_blueprint(fp)

	// Truncate excerpt in serialized output to keep zero-bloat reports
	mut clean_probe := fp.probe
	clean_probe.body_excerpt = '<${fp.probe.body_excerpt.len} bytes>'
	report := ReconCaptureReport{
		network:     snap
		fingerprint: FingerprintReport{
			probe:      clean_probe
			bayesian:   fp.bayesian
			top_driver: fp.top_driver
			top_vendor: fp.top_vendor
			top_model:  fp.top_model
			confidence: fp.confidence
			supported:  fp.supported
		}
		blueprint:   bp
	}
	if out_json != '' {
		parent := os.dir(out_json)
		if parent != '' && parent != '.' {
			os.mkdir_all(parent)!
		}
		os.write_file(out_json, json2.encode(report, prettify: true))!
	}
	return report
}
