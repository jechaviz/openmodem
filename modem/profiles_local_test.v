module modem

fn test_opendns_familyshield_profile_defaults() {
	p := get_profile(default_profile_id) or { panic(err) }
	assert p.id == 'opendns-familyshield'
	assert p.ipv4 == ['208.67.222.123', '208.67.220.123']
	assert p.ipv6 == ['2620:119:35::123', '2620:119:53::123']
	assert p.blocks_adult
	assert p.blocks_malware
}

fn test_custom_profile_validation() {
	ok := build_custom_profile(['208.67.222.123'], ['2620:119:35::123'], 'Mi Filtro') or {
		panic(err)
	}
	assert ok.id == 'custom'
	assert ok.ipv4 == ['208.67.222.123']

	if _ := build_custom_profile(['999.1.1.1'], []string{}, 'Bad') {
		assert false, 'debió fallar IPv4 inválida'
	}
}

fn test_local_dns_plan_cross_platform() {
	prof := opendns_familyshield_profile()

	win := build_local_dns_plan(prof, 'Wi-Fi', 'windows')
	assert win.shell_preview[0].contains('208.67.222.123')
	assert win.shell_preview[0].contains('2620:119:35::123')
	assert win.rollback_commands[0].contains('ResetServerAddresses')

	lin := build_local_dns_plan(prof, 'HomeWiFi', 'linux')
	assert lin.commands.len == 3
	assert lin.shell_preview[0].contains('ipv4.ignore-auto-dns')
	assert lin.shell_preview[1].contains('ipv6.ignore-auto-dns')

	mac := build_local_dns_plan(prof, 'Wi-Fi', 'macos')
	assert mac.shell_preview[0].contains('networksetup -setdnsservers')
}
