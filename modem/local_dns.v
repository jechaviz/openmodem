module modem

import os

pub struct LocalDnsPlan {
pub:
	os_name           string
	iface             string
	profile_id        string
	ipv4              []string
	ipv6              []string
	commands          [][]string
	shell_preview     []string
	rollback_commands []string
	requires_admin    bool = true
}

pub struct LocalExecResult {
pub:
	command   string
	exit_code int
	stdout    string
	stderr    string
}

pub fn build_local_dns_plan(profile DnsProfile, iface_override string, os_override string) LocalDnsPlan {
	os_name := if os_override.trim_space() != '' {
		os_override.trim_space()
	} else {
		os.user_os()
	}
	iface := if iface_override.trim_space() != '' {
		iface_override.trim_space()
	} else {
		snap := discover_network()
		if snap.iface != '' { snap.iface } else { 'Wi-Fi' }
	}

	mut commands := [][]string{}
	mut preview := []string{}
	mut rollback := []string{}

	low_os := os_name.to_lower()
	if low_os == 'windows' {
		mut all_quoted := []string{}
		for s in profile.ipv4 {
			all_quoted << "'${s}'"
		}
		for s in profile.ipv6 {
			all_quoted << "'${s}'"
		}
		joined := all_quoted.join(',')
		ps_body := "Set-DnsClientServerAddress -InterfaceAlias '${iface}' -ServerAddresses @(${joined}); Clear-DnsClientCache"
		cmd := ['powershell', '-NoProfile', '-Command', ps_body]
		commands << cmd
		preview << "Set-DnsClientServerAddress -InterfaceAlias '${iface}' -ServerAddresses @(${joined})"
		preview << 'Clear-DnsClientCache'
		rollback << "Set-DnsClientServerAddress -InterfaceAlias '${iface}' -ResetServerAddresses"
	} else if low_os == 'macos' || low_os == 'darwin' {
		mut cmd := ['networksetup', '-setdnsservers', iface]
		cmd << profile.ipv4
		cmd << profile.ipv6
		commands << cmd
		preview << shell_join_args(cmd)
		rollback << "networksetup -setdnsservers '${iface}' Empty"
	} else {
		if profile.ipv4.len > 0 {
			c4 := ['nmcli', 'con', 'mod', iface, 'ipv4.ignore-auto-dns', 'yes', 'ipv4.dns',
				profile.ipv4.join(' ')]
			commands << c4
			preview << shell_join_args(c4)
		}
		if profile.ipv6.len > 0 {
			c6 := ['nmcli', 'con', 'mod', iface, 'ipv6.ignore-auto-dns', 'yes', 'ipv6.dns',
				profile.ipv6.join(' ')]
			commands << c6
			preview << shell_join_args(c6)
		}
		up_cmd := ['nmcli', 'con', 'up', iface]
		commands << up_cmd
		preview << shell_join_args(up_cmd)
		rollback << "nmcli con mod '${iface}' ipv4.ignore-auto-dns no ipv4.dns '' ipv6.ignore-auto-dns no ipv6.dns '' && nmcli con up '${iface}'"
	}

	return LocalDnsPlan{
		os_name:           os_name
		iface:             iface
		profile_id:        profile.id
		ipv4:              profile.ipv4
		ipv6:              profile.ipv6
		commands:          commands
		shell_preview:     preview
		rollback_commands: rollback
	}
}

pub fn apply_local_dns_plan(plan LocalDnsPlan) []LocalExecResult {
	mut out := []LocalExecResult{}
	for cmd in plan.commands {
		res := os.exec(cmd)
		out << LocalExecResult{
			command:   shell_join_args(cmd)
			exit_code: res.exit_code
			stdout:    res.output.trim_space()
		}
	}
	return out
}
