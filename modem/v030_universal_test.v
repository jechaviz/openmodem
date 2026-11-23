module modem

import compress.zlib
import encoding.binary

fn test_upnp_xml_parser_extracts_device_and_services() {
	xml := '<?xml version="1.0"?><root><device>' +
		'<friendlyName>Sagemcom F@ST 3890 V3</friendlyName>' +
		'<manufacturer>Sagemcom Broadband SAS</manufacturer>' +
		'<modelName>FAST3890V3</modelName>' +
		'<modelNumber>3890v3-izzi</modelNumber>' +
		'<presentationURL>http://192.168.0.1/</presentationURL>' +
		'<serviceList>' +
		'<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType></service>' +
		'<service><serviceType>urn:schemas-upnp-org:service:LANHostConfigManagement:1</serviceType></service>' +
		'</serviceList></device></root>'
	dev := parse_upnp_description_xml('http://192.168.0.1:49152/rootDesc.xml', 'Linux/UPnP',
		'uuid:test', xml)
	assert dev.manufacturer == 'Sagemcom Broadband SAS'
	assert dev.model_name == 'FAST3890V3'
	assert dev.services.len == 2
	assert 'urn:schemas-upnp-org:service:LANHostConfigManagement:1' in dev.services
}

fn test_firmware_forensics_uimage_squashfs_elf_zlib_and_cusum() {
	mut img := []u8{}

	// 1. 64-byte U-Boot uImage header
	mut uimg := []u8{len: 64}
	uimg[0] = 0x27
	uimg[1] = 0x05
	uimg[2] = 0x19
	uimg[3] = 0x56
	binary.big_endian_put_u32(mut uimg[12..16], 4096)
	binary.big_endian_put_u32(mut uimg[16..20], 0x80010000)
	binary.big_endian_put_u32(mut uimg[20..24], 0x80010000)
	name := 'OpenModem-Test-Kernel'.bytes()
	for i, b in name {
		uimg[32 + i] = b
	}
	img << uimg

	// 2. 512 bytes zero padding (low entropy segment)
	img << []u8{len: 512, init: 0}

	// 3. 96-byte SquashFS v4 LE LZMA superblock
	mut sq := []u8{len: 96}
	sq[0] = `h`
	sq[1] = `s`
	sq[2] = `q`
	sq[3] = `s`
	binary.little_endian_put_u32(mut sq[4..8], 412)
	binary.little_endian_put_u32(mut sq[12..16], 131072)
	binary.little_endian_put_u16(mut sq[20..22], 2) // lzma
	binary.little_endian_put_u16(mut sq[28..30], 4) // v4
	img << sq

	// 4. Minimal ELF64 AArch64 header
	mut elf := []u8{len: 32}
	elf[0] = 0x7f
	elf[1] = `E`
	elf[2] = `L`
	elf[3] = `F`
	elf[4] = 2 // 64-bit
	elf[5] = 1 // LE
	binary.little_endian_put_u16(mut elf[18..20], 183) // AArch64
	img << elf

	// 5. Embedded zlib-compressed TR-181 DNS payload (must be decoded in memory!)
	secret_cfg := '<cfg model="FAST3890"><param>Device.DNS.Client.Server</param><param>X_CISCO_COM_DNS</param></cfg>'.bytes()
	zblob := zlib.compress(secret_cfg) or { panic(err) }
	img << zblob

	// 6. 512-byte pseudo-random high-entropy block for CUSUM change-point
	mut hi := []u8{cap: 512}
	for i in 0 .. 512 {
		hi << u8((i * 73 + 19) & 0xff)
	}
	img << hi

	rep := analyze_firmware_bytes(img, 'synthetic_fw.bin', 'deadbeef')
	mut kinds := []string{}
	for c in rep.containers {
		kinds << c.kind
	}
	assert 'uboot_uimage' in kinds
	assert 'squashfs_le' in kinds
	assert 'elf_binary' in kinds
	assert rep.zlib_decompressed >= 1
	assert 'Device.DNS.Client.Server' in rep.dns_model_keys
	assert 'X_CISCO_COM_DNS' in rep.dns_model_keys
	assert 'FAST3890' in rep.dns_model_keys
	assert rep.entropy_segments.len >= 2
}

fn test_apple_mobileconfig_and_browser_doh_policy() {
	prof := opendns_familyshield_profile()
	mc := generate_apple_mobileconfig(prof)
	assert mc.contains('com.apple.dnsSettings.managed')
	assert mc.contains('<string>HTTPS</string>')
	assert mc.contains('https://doh.familyshield.opendns.com/dns-query')
	assert mc.contains('208.67.222.123')
	assert mc.contains('2620:119:35::123')

	pol := generate_browser_doh_policy(prof)
	assert pol.contains('"DnsOverHttpsMode": "secure"')
	assert pol.contains('doh.familyshield.opendns.com')

	reg := generate_windows_browser_doh_reg(prof)
	assert reg.contains('Policies\\Google\\Chrome')
	assert reg.contains('Policies\\Microsoft\\Edge')
}

fn test_all_four_drivers_registered() {
	drvs := list_drivers()
	assert drvs.len == 4
	for id in ['sagemcom_rdkb', 'openwrt_luci', 'huawei_ont', 'zte_ont'] {
		d := create_driver(id, '192.168.0.1', 'http', 5000) or { panic(err) }
		assert d.driver_id() == id
	}
}
