module modem

pub struct FormFieldMeta {
pub:
	key      string
	id       string
	name     string
	kind     string
	value    string
	disabled bool
	readonly bool
}

pub struct EndpointContract {
pub:
	page              string
	action_url        string
	method            string = 'POST'
	fields            []FormFieldMeta
	ajax_sites        []AjaxMutationSite
	dns_ipv4_editable bool
	dns_ipv6_editable bool
	notes             []string
}

pub struct ModemState {
pub mut:
	driver_id        string
	gateway          string
	vendor           string
	model            string
	firmware         string
	hardware_version string
	current_dns_ipv4 []string
	current_dns_ipv6 []string
	dns_ipv4_editable bool
	dns_ipv6_editable bool
	endpoints        []EndpointContract
	warnings         []string
	remediation      []RemediationOption
}

pub struct PlannedRequest {
pub:
	page        string
	method      string
	url         string
	path        string
	config_info map[string]string
}

pub struct DnsApplyResult {
pub:
	driver_id        string
	gateway          string
	profile_id       string
	dry_run          bool
	applied          bool
	planned_requests []PlannedRequest
	warnings         []string
	message          string
}

pub struct DriverInfo {
pub:
	id               string
	display_name     string
	supported_models []string
}

pub interface ModemDriver {
	driver_id() string
mut:
	login(username string, password string) !
	inspect() !ModemState
	apply_dns(profile DnsProfile, dry_run bool) !DnsApplyResult
	backup_config(output_path string) !string
	logout()
}

pub fn list_drivers() []DriverInfo {
	return [
		DriverInfo{
			id:               'sagemcom_rdkb'
			display_name:     'Sagemcom RDK-B (F@ST 3890 V3 / izzi)'
			supported_models: ['FAST3890V3', 'F@ST 3890', 'F@ST 3896', 'RDK-B PHP Gateway']
		},
		DriverInfo{
			id:               'openwrt_luci'
			display_name:     'OpenWrt / LuCI (JSON-RPC + Anti-Bypass DNS)'
			supported_models: ['OpenWrt 21.02+', 'OpenWrt 22.03+', 'OpenWrt 23.05+', 'OpenWrt 24.10+']
		},
		DriverInfo{
			id:               'huawei_ont'
			display_name:     'Huawei ONT (HG8245 / EG8145 / HG8012H)'
			supported_models: ['HG8245H', 'EG8145V5', 'HG8012H', 'Huawei Dopra/VRP']
		},
		DriverInfo{
			id:               'zte_ont'
			display_name:     'ZTE ONT (F670L / F680)'
			supported_models: ['F670L', 'F680', 'ZTE getpage.gch']
		},
	]
}

pub fn create_driver(driver_id string, gateway string, scheme string, timeout_ms int) !ModemDriver {
	key := driver_id.trim_space().to_lower()
	return match key {
		'sagemcom_rdkb' {
			ModemDriver(new_sagemcom_rdkb_driver(gateway, scheme, timeout_ms))
		}
		'openwrt_luci' {
			ModemDriver(new_openwrt_luci_driver(gateway, scheme, timeout_ms))
		}
		'huawei_ont' {
			ModemDriver(new_huawei_ont_driver(gateway, scheme, timeout_ms))
		}
		'zte_ont' {
			ModemDriver(new_zte_ont_driver(gateway, scheme, timeout_ms))
		}
		else {
			error("Driver '${driver_id}' no registrado. Disponibles: sagemcom_rdkb, openwrt_luci, huawei_ont, zte_ont")
		}
	}
}
