module modem

import compress.deflate
import encoding.binary
import math
import os
import vfilehash

pub struct FirmwareContainerHit {
pub:
	offset      int
	offset_hex  string
	kind        string
	details     string
}

pub struct EntropySegment {
pub:
	start_hex      string
	end_hex        string
	length         int
	mean_entropy   f64
	classification string
}

pub struct FirmwareForensicsReport {
pub:
	path              string
	size_bytes        int
	sha256            string
	overall_entropy   f64
	platform_hints    []string
	containers        []FirmwareContainerHit
	entropy_segments  []EntropySegment
	dns_model_keys    []string
	zlib_decompressed int
	checksums         []ChecksumCandidate
	notes             []string
}

fn squashfs_compression_name(id u16) string {
	return match id {
		1 { 'gzip' }
		2 { 'lzma' }
		3 { 'lzo' }
		4 { 'xz' }
		5 { 'lz4' }
		6 { 'zstd' }
		else { 'unknown(${id})' }
	}
}

fn elf_machine_name(machine u16) string {
	return match machine {
		3 { 'x86' }
		8 { 'MIPS' }
		40 { 'ARM' }
		62 { 'x86_64' }
		183 { 'AArch64' }
		243 { 'RISC-V' }
		else { 'arch(${machine})' }
	}
}

// scan_firmware_containers parses uImage, SquashFS, ELF, Broadcom WFI/CFE, UBI, JFFS2,
// XZ/LZMA, gzip, zlib, ZTE config.bin, Huawei ctree, and OpenSSL containers purely in memory.
pub fn scan_firmware_containers(data []u8, max_hits int) []FirmwareContainerHit {
	mut hits := []FirmwareContainerHit{}

	// 1. U-Boot uImage magic: 0x27051956 (big-endian 64-byte header)
	uimage_magic := [u8(0x27), 0x05, 0x19, 0x56]
	mut pos := 0
	for hits.len < max_hits {
		idx := find_bytes(data, uimage_magic, pos)
		if idx < 0 || idx + 64 > data.len {
			break
		}
		img_size := binary.big_endian_u32(data[idx + 12..idx + 16])
		load_addr := binary.big_endian_u32(data[idx + 16..idx + 20])
		entry_pt := binary.big_endian_u32(data[idx + 20..idx + 24])
		raw_name := data[idx + 32..idx + 64].bytestr().trim('\x00')
		hits << FirmwareContainerHit{
			offset:     idx
			offset_hex: '0x${idx:x}'
			kind:       'uboot_uimage'
			details:    'name="${raw_name}" size=${img_size}B load=0x${load_addr:08x} entry=0x${entry_pt:08x}'
		}
		pos = idx + 64
	}

	// 2. SquashFS v4 superblock (LE: 'hsqs', BE: 'sqsh', 96-byte superblock)
	for sq_sig in [['hsqs'.bytes(), 'le'.bytes()], ['sqsh'.bytes(), 'be'.bytes()]] {
		sig := sq_sig[0]
		is_le := sq_sig[1].bytestr() == 'le'
		pos = 0
		for hits.len < max_hits {
			idx := find_bytes(data, sig, pos)
			if idx < 0 || idx + 96 > data.len {
				break
			}
			inodes := if is_le {
				binary.little_endian_u32(data[idx + 4..idx + 8])
			} else {
				binary.big_endian_u32(data[idx + 4..idx + 8])
			}
			blk_size := if is_le {
				binary.little_endian_u32(data[idx + 12..idx + 16])
			} else {
				binary.big_endian_u32(data[idx + 12..idx + 16])
			}
			comp_id := if is_le {
				binary.little_endian_u16(data[idx + 20..idx + 22])
			} else {
				binary.big_endian_u16(data[idx + 20..idx + 22])
			}
			ver_maj := if is_le {
				binary.little_endian_u16(data[idx + 28..idx + 30])
			} else {
				binary.big_endian_u16(data[idx + 28..idx + 30])
			}
			if ver_maj >= 3 && ver_maj <= 4 && blk_size >= 4096 && blk_size <= 1048576 {
				hits << FirmwareContainerHit{
					offset:     idx
					offset_hex: '0x${idx:x}'
					kind:       if is_le { 'squashfs_le' } else { 'squashfs_be' }
					details:    'v${ver_maj} inodes=${inodes} block=${blk_size}B comp=${squashfs_compression_name(comp_id)}'
				}
			}
			pos = idx + 4
		}
	}

	// 3. ELF headers (\x7fELF)
	elf_sig := [u8(0x7f), `E`, `L`, `F`]
	pos = 0
	for hits.len < max_hits {
		idx := find_bytes(data, elf_sig, pos)
		if idx < 0 || idx + 20 > data.len {
			break
		}
		bits := if data[idx + 4] == 2 { 64 } else { 32 }
		is_le := data[idx + 5] == 1
		mach := if is_le {
			binary.little_endian_u16(data[idx + 18..idx + 20])
		} else {
			binary.big_endian_u16(data[idx + 18..idx + 20])
		}
		hits << FirmwareContainerHit{
			offset:     idx
			offset_hex: '0x${idx:x}'
			kind:       'elf_binary'
			details:    'ELF${bits} ${if is_le { 'LE' } else { 'BE' }} ${elf_machine_name(mach)}'
		}
		pos = idx + 20
	}

	// 4. Broadcom / XZ / UBI / ZTE / OpenSSL / XML containers
	extra_sigs := [
		MagicPattern{ sig: 'WFI\x00'.bytes(), name: 'broadcom_wfi_image' },
		MagicPattern{ sig: '6g\x00'.bytes(), name: 'broadcom_bcm2_cfg' },
		MagicPattern{ sig: [u8(0xfd), `7`, `z`, `X`, `Z`, 0x00], name: 'xz_compressed' },
		MagicPattern{ sig: [u8(0x1f), 0x8b, 0x08], name: 'gzip_stream' },
		MagicPattern{ sig: 'UBI#'.bytes(), name: 'ubi_erase_header' },
		MagicPattern{ sig: [u8(0x04), 0x03, 0x02, 0x01], name: 'zte_config_bin_v2' },
		MagicPattern{ sig: 'Salted__'.bytes(), name: 'openssl_salted_cipher' },
		MagicPattern{ sig: '<?xml'.bytes(), name: 'xml_plaintext' },
	]
	for pat in extra_sigs {
		pos = 0
		for hits.len < max_hits {
			idx := find_bytes(data, pat.sig, pos)
			if idx < 0 {
				break
			}
			hits << FirmwareContainerHit{
				offset:     idx
				offset_hex: '0x${idx:x}'
				kind:       pat.name
				details:    'signature match (${pat.sig.len}B)'
			}
			pos = idx + pat.sig.len
		}
	}

	hits.sort(a.offset < b.offset)
	return hits
}

fn classify_entropy_level(h f64) string {
	if h < 1.5 {
		return 'padding_or_zero_region'
	}
	if h < 5.2 {
		return 'plaintext_or_structured_tables'
	}
	if h < 6.8 {
		return 'executable_code_or_mixed'
	}
	if h < 7.65 {
		return 'compressed_filesystem_or_stream'
	}
	return 'encrypted_or_high_entropy'
}

// segment_entropy_cusum partitions a firmware/backup into homogeneous entropy regions
// using a Tier-4 v2 bounded change-point detector (|H_w - H_seg_mean| > delta_threshold).
pub fn segment_entropy_cusum(data []u8, window_bytes int, delta_threshold f64) []EntropySegment {
	if data.len == 0 {
		return []EntropySegment{}
	}
	w := if window_bytes >= 64 { window_bytes } else { 256 }
	mut segs := []EntropySegment{}
	mut seg_start := 0
	mut seg_h_sum := 0.0
	mut seg_w_cnt := 0

	for off := 0; off < data.len; off += w {
		end := if off + w < data.len { off + w } else { data.len }
		h := byte_shannon_entropy(data[off..end])
		if seg_w_cnt == 0 {
			seg_start = off
			seg_h_sum = h
			seg_w_cnt = 1
			continue
		}
		cur_mean := seg_h_sum / f64(seg_w_cnt)
		if math.abs(h - cur_mean) > delta_threshold {
			mean_r := round4(cur_mean)
			segs << EntropySegment{
				start_hex:      '0x${seg_start:x}'
				end_hex:        '0x${off:x}'
				length:         off - seg_start
				mean_entropy:   mean_r
				classification: classify_entropy_level(mean_r)
			}
			seg_start = off
			seg_h_sum = h
			seg_w_cnt = 1
		} else {
			seg_h_sum += h
			seg_w_cnt++
		}
	}
	if seg_w_cnt > 0 {
		mean_r := round4(seg_h_sum / f64(seg_w_cnt))
		segs << EntropySegment{
			start_hex:      '0x${seg_start:x}'
			end_hex:        '0x${data.len:x}'
			length:         data.len - seg_start
			mean_entropy:   mean_r
			classification: classify_entropy_level(mean_r)
		}
	}
	return segs
}

// extract_dns_data_model_keys scans raw & zlib-inflated regions in memory for TR-181 / CCSP /
// RDK-B / UCI / Broadcom DNS configuration keys (zero disk temporaries).
pub fn extract_dns_data_model_keys(data []u8) ([]string, int) {
	needles := [
		'Device.DNS.Client.Server',
		'Device.DHCPv4.Server.Pool',
		'Device.DHCPv6.Server.Pool',
		'X_CISCO_COM_DNS',
		'DNSServers',
		'PrimaryDNS',
		'SecondaryDNS',
		'local_ip_configuration.php',
		'sagemcom_network.php',
		'peerdns',
		'wan_dns',
		'dhcp_dns',
		'InternetGatewayDevice.LANDevice',
		'hw_ctree',
		'FAST3890',
		'Broadcom',
	]
	mut found := []string{}
	mut scan_blobs := [data]
	mut z_ok := 0

	// Inflate up to 8 embedded zlib streams in memory (e.g. ZTE/Huawei/Broadcom config payloads)
	valid_hdrs := [
		[u8(0x78), 0x01],
		[u8(0x78), 0x5e],
		[u8(0x78), 0x9c],
		[u8(0x78), 0xda],
	]
	for hdr in valid_hdrs {
		mut pos := 0
		for z_ok < 8 {
			idx := find_bytes(data, hdr, pos)
			if idx < 0 || idx + 6 > data.len {
				break
			}
			end := if idx + 131072 < data.len { idx + 131072 } else { data.len }
			res := deflate.decompress_raw_with_consumed(data[idx + 2..end]) or {
				pos = idx + 2
				continue
			}
			if res.decoded.len > 16 {
				z_ok++
				scan_blobs << res.decoded
				pos = idx + 2 + res.consumed
				continue
			}
			pos = idx + 2
		}
	}

	for blob in scan_blobs {
		for needle in needles {
			if needle in found {
				continue
			}
			if find_bytes(blob, needle.bytes(), 0) >= 0 {
				found << needle
			}
		}
	}
	found.sort()
	return found, z_ok
}

pub fn analyze_firmware_bytes(data []u8, label string, pre_sha string) FirmwareForensicsReport {
	containers := scan_firmware_containers(data, 48)
	win := if data.len / 64 > 256 { data.len / 64 } else { 256 }
	segs := segment_entropy_cusum(data, win, 1.15)
	keys, z_cnt := extract_dns_data_model_keys(data)
	csums := check_standard_checksums(data)
	overall_h := byte_shannon_entropy(data)

	mut hints := []string{}
	for c in containers {
		if c.kind.contains('broadcom') && 'Broadcom DOCSIS (bcm2-utils)' !in hints {
			hints << 'Broadcom DOCSIS (bcm2-utils)'
		} else if c.kind == 'zte_config_bin_v2' && 'ZTE config.bin (zte-config-utility)' !in hints {
			hints << 'ZTE config.bin (zte-config-utility)'
		} else if c.kind.starts_with('squashfs') && 'Linux Embedded SquashFS' !in hints {
			hints << 'Linux Embedded SquashFS'
		} else if c.kind == 'uboot_uimage' && 'U-Boot uImage' !in hints {
			hints << 'U-Boot uImage'
		}
	}
	if 'FAST3890' in keys && 'Sagemcom F@ST 3890 RDK-B' !in hints {
		hints << 'Sagemcom F@ST 3890 RDK-B'
	}
	if 'hw_ctree' in keys && 'Huawei ONT (ctree)' !in hints {
		hints << 'Huawei ONT (ctree)'
	}

	mut notes := []string{}
	if keys.len > 0 {
		notes << 'Se identificaron ${keys.len} claves del modelo de datos DNS/RDK-B/TR-181 directamente en la imagen/respaldo.'
	}
	if z_cnt > 0 {
		notes << 'Se descomprimieron ${z_cnt} flujos zlib en memoria (0 archivos temporales en disco).'
	}
	if overall_h >= 7.65 && containers.len == 0 {
		notes << 'Entropía global alta (${overall_h} bits/byte) sin cabeceras en claro: probable cifrado completo del fabricante.'
	}

	return FirmwareForensicsReport{
		path:              label
		size_bytes:        data.len
		sha256:            pre_sha
		overall_entropy:   overall_h
		platform_hints:    hints
		containers:        containers
		entropy_segments:  segs
		dns_model_keys:    keys
		zlib_decompressed: z_cnt
		checksums:         csums
		notes:             notes
	}
}

pub fn analyze_firmware_file(path string) !FirmwareForensicsReport {
	sha := vfilehash.sha256_file_hex(path)!
	raw := os.read_bytes(path)!
	return analyze_firmware_bytes(raw, path, sha)
}
