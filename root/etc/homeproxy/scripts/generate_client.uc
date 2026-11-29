#!/usr/bin/ucode
/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2023-2025 ImmortalWrt.org
 */

'use strict';

import { readfile, writefile } from 'fs';
import { isnan } from 'math';
import { connect } from 'ubus';
import { cursor } from 'uci';

import {
	isEmpty, parseURL, strToBool, strToInt, strToTime,
	removeBlankAttrs, validation, getFakeIPConfig, HP_DIR, RUN_DIR
} from 'homeproxy';

const ubus = connect();

/* const features = ubus.call('luci.homeproxy', 'singbox_get_features') || {}; */

/* UCI config start */
const uci = cursor();

const uciconfig = 'homeproxy';
uci.load(uciconfig);

const uciinfra = 'infra',
      ucimain = 'config',
      ucicontrol = 'control';

const ucidnssetting = 'dns',
      ucidnsserver = 'dns_server',
      ucidnsrule = 'dns_rule';

const uciroutingsetting = 'routing',
      uciroutingnode = 'routing_node',
      uciroutingrule = 'routing_rule';

const ucinode = 'node';
const uciruleset = 'ruleset';

const routing_mode = uci.get(uciconfig, ucimain, 'routing_mode') || 'bypass_mainland_china';

let wan_dns = ubus.call('network.interface', 'status', {'interface': 'wan'})?.['dns-server']?.[0];
if (!wan_dns)
	wan_dns = (routing_mode in ['proxy_mainland_china', 'global']) ? '8.8.8.8' : '223.5.5.5';

const dns_port = uci.get(uciconfig, uciinfra, 'dns_port') || '5333';

const ntp_server = uci.get(uciconfig, uciinfra, 'ntp_server') || 'time.apple.com';

const ipv6_support = uci.get(uciconfig, ucimain, 'ipv6_support') || '0';

let main_node, main_udp_node, dedicated_udp_node, default_outbound, default_outbound_dns,
    domain_strategy, dns_server, china_dns_server, dns_default_strategy,
    dns_default_server, dns_disable_cache, dns_disable_cache_expire,
    dns_reverse_mapping, dns_client_subnet, cache_file_store_dns,
    direct_domain_list, proxy_domain_list;

if (routing_mode !== 'custom') {
	main_node = uci.get(uciconfig, ucimain, 'main_node') || 'nil';
	main_udp_node = uci.get(uciconfig, ucimain, 'main_udp_node') || 'nil';
	dedicated_udp_node = !isEmpty(main_udp_node) && !(main_udp_node in ['same', main_node]);

	dns_server = uci.get(uciconfig, ucimain, 'dns_server');
	if (isEmpty(dns_server) || dns_server === 'wan')
		dns_server = wan_dns;

	if (routing_mode === 'bypass_mainland_china') {
		china_dns_server = uci.get(uciconfig, ucimain, 'china_dns_server');
		if (isEmpty(china_dns_server) || type(china_dns_server) !== 'string' || china_dns_server === 'wan')
			china_dns_server = wan_dns;
	}
	dns_default_strategy = (ipv6_support !== '1') ? 'ipv4_only' : null;

	direct_domain_list = trim(readfile(HP_DIR + '/resources/direct_list.txt'));
	if (direct_domain_list)
		direct_domain_list = split(direct_domain_list, /[\r\n]/);

	proxy_domain_list = trim(readfile(HP_DIR + '/resources/proxy_list.txt'));
	if (proxy_domain_list)
		proxy_domain_list = split(proxy_domain_list, /[\r\n]/);
} else {
	/* DNS settings */
	dns_default_strategy = uci.get(uciconfig, ucidnssetting, 'default_strategy');
	dns_default_server = uci.get(uciconfig, ucidnssetting, 'default_server');
	dns_disable_cache = uci.get(uciconfig, ucidnssetting, 'disable_cache');
	dns_disable_cache_expire = uci.get(uciconfig, ucidnssetting, 'disable_cache_expire');
	dns_reverse_mapping = uci.get(uciconfig, ucidnssetting, 'reverse_mapping') || '0';
	dns_client_subnet = uci.get(uciconfig, ucidnssetting, 'client_subnet');
	cache_file_store_dns = uci.get(uciconfig, ucidnssetting, 'cache_file_store_dns');

	/* Routing settings */
	default_outbound = uci.get(uciconfig, uciroutingsetting, 'default_outbound') || 'nil';
	default_outbound_dns = uci.get(uciconfig, uciroutingsetting, 'default_outbound_dns') || 'default-dns';
	domain_strategy = uci.get(uciconfig, uciroutingsetting, 'domain_strategy');
}

const fakeip = getFakeIPConfig(uci);

const custom_reverse_mapping = routing_mode === 'custom' && dns_reverse_mapping === '1';
const custom_domain_routing = custom_reverse_mapping || fakeip.active;

const proxy_mode = uci.get(uciconfig, ucimain, 'proxy_mode') || 'redirect_tproxy',
      default_interface = uci.get(uciconfig, ucicontrol, 'bind_interface');

const mixed_port = uci.get(uciconfig, uciinfra, 'mixed_port') || '5330';

let self_mark, redirect_port, tproxy_port, tun_name,
    tun_addr4, tun_addr6, tun_mtu, tcpip_stack,
    endpoint_independent_nat, udp_timeout;

if (routing_mode === 'custom')
	udp_timeout = uci.get(uciconfig, uciroutingsetting, 'udp_timeout');
else
	udp_timeout = uci.get(uciconfig, 'infra', 'udp_timeout');

if (match(proxy_mode, /redirect/)) {
	self_mark = uci.get(uciconfig, 'infra', 'self_mark') || '100';
	redirect_port = uci.get(uciconfig, 'infra', 'redirect_port') || '5331';
}
if (match(proxy_mode, /tproxy/))
	if (main_udp_node !== 'nil' || routing_mode === 'custom')
		tproxy_port = uci.get(uciconfig, 'infra', 'tproxy_port') || '5332';
if (match(proxy_mode, /tun/)) {
	tun_name = uci.get(uciconfig, uciinfra, 'tun_name') || 'singtun0';
	tun_addr4 = uci.get(uciconfig, uciinfra, 'tun_addr4') || '172.19.0.1/30';
	tun_addr6 = uci.get(uciconfig, uciinfra, 'tun_addr6') || 'fdfe:dcba:9876::1/126';
	tun_mtu = uci.get(uciconfig, uciinfra, 'tun_mtu') || '9000';
	tcpip_stack = 'system';
	if (routing_mode === 'custom') {
		tcpip_stack = uci.get(uciconfig, uciroutingsetting, 'tcpip_stack') || 'system';
		endpoint_independent_nat = uci.get(uciconfig, uciroutingsetting, 'endpoint_independent_nat');
	}
}

const log_level = uci.get(uciconfig, ucimain, 'log_level') || 'warn';
const api_enabled = uci.get(uciconfig, ucimain, 'api_enabled') === '1';
let dns_vpn_endpoints = [];
/* UCI config end */

/* Config helper start */
function parse_port(strport) {
	if (type(strport) !== 'array' || isEmpty(strport))
		return null;

	let ports = [];
	for (let i in strport)
		push(ports, int(i));

	return ports;

}

function parse_dnsserver(server_addr, default_protocol) {
	if (isEmpty(server_addr))
		return null;

	if (!match(server_addr, /:\/\//))
		server_addr = (default_protocol || 'udp') + '://' + (validation('ip6addr', server_addr) ? `[${server_addr}]` : server_addr);
	server_addr = parseURL(server_addr);

	return {
		type: server_addr.protocol,
		server: server_addr.hostname,
		server_port: strToInt(server_addr.port),
		path: (server_addr.pathname !== '/') ? server_addr.pathname : null,
	}
}

function parse_dnsquery(strquery) {
	if (type(strquery) !== 'array' || isEmpty(strquery))
		return null;

	let querys = [];
	for (let i in strquery)
		isnan(int(i)) ? push(querys, i) : push(querys, int(i));

	return querys;

}

function generate_endpoint(node) {
	if (type(node) !== 'object' || isEmpty(node))
		return null;

	const endpoint = {
		type: (node.type === 'openvpn') ? 'openvpn-client' : node.type,
		tag: 'cfg-' + node['.name'] + '-out',
		mtu: (node.type === 'wireguard') ? strToInt(node.wireguard_mtu) : strToInt(node.vpn_mtu),
		private_key: node.wireguard_private_key,
		peers: (node.type === 'wireguard') ? [
			{
				address: node.address,
				port: strToInt(node.port),
				allowed_ips: [
					'0.0.0.0/0',
					'::/0'
				],
				persistent_keepalive_interval: strToInt(node.wireguard_persistent_keepalive_interval),
				public_key: node.wireguard_peer_public_key,
				pre_shared_key: node.wireguard_pre_shared_key,
				reserved: parse_port(node.wireguard_reserved),
			}
		] : null,
		tcp_fast_open: strToBool(node.tcp_fast_open),
		tcp_multi_path: strToBool(node.tcp_multi_path),
		udp_fragment: strToBool(node.udp_fragment),
		network_namespace: node.network_namespace,

		/* OpenConnect */
		system: (node.type in ['wireguard', 'openconnect', 'openvpn']) ? false : null,
		name: (node.type in ['openconnect', 'openvpn']) ? node.label : null,
		server: (node.type in ['openconnect', 'openvpn']) ? node.address : null,
		server_port: (node.type === 'openvpn') ? strToInt(node.port) : null,
		mode: (node.type === 'openvpn') ? node.openvpn_mode : null,
		network: (node.type === 'openvpn') ? node.openvpn_network : null,
		address: (node.type === 'openvpn') ? node.openvpn_address : node.wireguard_local_address,
		peer_address: (node.type === 'openvpn') ? node.openvpn_peer_address : null,
		static_key_path: (node.type === 'openvpn') ? node.openvpn_static_key_path : null,
		key_direction: (node.type === 'openvpn') ? node.openvpn_key_direction : null,
		flavor: (node.type === 'openconnect') ? node.openconnect_flavor : null,
		username: (node.type in ['openconnect', 'openvpn']) ? node.username : null,
		password: (node.type in ['openconnect', 'openvpn']) ? node.password : null,
		no_udp: (node.type === 'openconnect') ? strToBool(node.openconnect_no_udp) : null,
		ipv6_disabled: (node.type === 'openconnect') ? strToBool(node.openconnect_ipv6_disabled) : null,
		tls: (node.type === 'openconnect') ? {
			insecure: strToBool(node.tls_insecure),
			server_name: node.tls_sni,
			certificate_authority_path: node.openconnect_ca_path,
			client_certificate_path: node.openconnect_client_certificate_path,
			client_key_path: node.openconnect_client_key_path
		} : (node.type === 'openvpn') ? {
			server_name: node.tls_sni,
			certificate_path: node.openvpn_ca_path,
			client_certificate_path: node.openvpn_client_certificate_path,
			client_key_path: node.openvpn_client_key_path
		} : null
	};

	return endpoint;
}

function generate_outbound(node) {
	if (type(node) !== 'object' || isEmpty(node))
		return null;
	if (node.type === 'direct' && (!isEmpty(node.address) || !isEmpty(node.port) ||
	    !isEmpty(node.override_address) || !isEmpty(node.override_port)))
		die(sprintf("Direct node '%s' uses the removed destination override. Use a routing rule with Override address/port instead.", node.label || node['.name']));

	const outbound = {
		type: node.type,
		tag: 'cfg-' + node['.name'] + '-out',
		routing_mark: strToInt(self_mark),

		server: node.address,
		server_port: strToInt(node.port),
		/* Hysteria(2) */
		server_ports: node.hysteria_hopping_port,

		username: (node.type !== 'ssh') ? node.username : null,
		user: (node.type === 'ssh') ? node.username : null,
		password: node.password,

		/* Direct */
		proxy_protocol: strToInt(node.proxy_protocol),
		/* AnyTLS */
		idle_session_check_interval: strToTime(node.anytls_idle_session_check_interval),
		idle_session_timeout: strToTime(node.anytls_idle_session_timeout),
		min_idle_session: strToInt(node.anytls_min_idle_session),
		/* Bridge */
		interface: (node.type === 'bridge') ? node.bridge_interface : null,
		bridge_name: (node.type === 'bridge') ? node.bridge_name : null,
		iproute2_table_index: (node.type === 'bridge') ? strToInt(node.bridge_iproute2_table_index) : null,
		iproute2_rule_index: (node.type === 'bridge') ? strToInt(node.bridge_iproute2_rule_index) : null,
		/* Hysteria (2) */
		hop_interval: strToTime(node.hysteria_hop_interval),
		hop_interval_max: strToTime(node.hysteria_hop_interval_max),
		bbr_profile: (node.type === 'hysteria2') ? node.hysteria_bbr_profile : null,
		up_mbps: strToInt(node.hysteria_up_mbps),
		down_mbps: strToInt(node.hysteria_down_mbps),
		obfs: node.hysteria_obfs_type ? {
			type: node.hysteria_obfs_type,
			password: node.hysteria_obfs_password,
			min_packet_size: (node.hysteria_obfs_type === 'gecko') ? strToInt(node.hysteria_obfs_min_packet_size) : null,
			max_packet_size: (node.hysteria_obfs_type === 'gecko') ? strToInt(node.hysteria_obfs_max_packet_size) : null
		} : node.hysteria_obfs_password,
		auth: (node.hysteria_auth_type === 'base64') ? node.hysteria_auth_payload : null,
		auth_str: (node.hysteria_auth_type === 'string') ? node.hysteria_auth_payload : null,
		recv_window_conn: strToInt(node.hysteria_recv_window_conn),
		recv_window: strToInt(node.hysteria_revc_window),
		disable_mtu_discovery: strToBool(node.hysteria_disable_mtu_discovery),
		disable_chrome_parrot: (node.type === 'hysteria2') ? strToBool(node.hysteria_disable_chrome_parrot) : null,
		realm: (node.type === 'hysteria2' && node.hysteria_realm_enabled === '1') ? {
			server_url: node.hysteria_realm_server_url,
			token: node.hysteria_realm_token,
			realm_id: node.hysteria_realm_id,
			stun_servers: node.hysteria_realm_stun_servers,
			ip_version: strToInt(node.hysteria_realm_ip_version),
			port_mapping: (node.hysteria_realm_port_mapping === '1') ? {
				enabled: true,
				timeout: strToTime(node.hysteria_realm_port_mapping_timeout),
				lifetime: strToTime(node.hysteria_realm_port_mapping_lifetime)
			} : null
		} : null,
		/* Snell */
		version: (node.type === 'snell') ? strToInt(node.snell_version) : ((node.type === 'shadowtls') ? strToInt(node.shadowtls_version) : ((node.type === 'socks') ? node.socks_version : null)),
		psk: (node.type === 'snell') ? node.snell_psk : null,
		userkey: (node.type === 'snell') ? node.snell_userkey : null,
		reuse: (node.type === 'snell') ? strToBool(node.snell_reuse) : null,
		network: (node.type === 'snell') ? node.snell_network : null,
		obfs_mode: (node.type === 'snell') ? node.snell_obfs_mode : null,
		obfs_host: (node.type === 'snell') ? node.snell_obfs_host : null,
		mode: (node.type === 'snell') ? node.snell_mode : null,
		/* Shadowsocks */
		method: node.shadowsocks_encrypt_method,
		plugin: node.shadowsocks_plugin,
		plugin_opts: node.shadowsocks_plugin_opts,
		/* ShadowTLS / Socks */
		/* SSH */
		client_version: node.ssh_client_version,
		host_key: node.ssh_host_key,
		host_key_algorithms: node.ssh_host_key_algo,
		private_key: node.ssh_priv_key,
		private_key_passphrase: node.ssh_priv_key_pp,
		/* Tuic */
		uuid: node.uuid,
		congestion_control: node.tuic_congestion_control,
		udp_relay_mode: node.tuic_udp_relay_mode,
		udp_over_stream: strToBool(node.tuic_udp_over_stream),
		zero_rtt_handshake: strToBool(node.tuic_enable_zero_rtt),
		heartbeat: strToTime(node.tuic_heartbeat),
		/* VLESS / VMess */
		flow: node.vless_flow,
		alter_id: strToInt(node.vmess_alterid),
		security: node.vmess_encrypt,
		global_padding: strToBool(node.vmess_global_padding),
		authenticated_length: strToBool(node.vmess_authenticated_length),
		packet_encoding: node.packet_encoding,

		multiplex: (node.multiplex === '1') ? {
			enabled: true,
			protocol: node.multiplex_protocol,
			max_connections: strToInt(node.multiplex_max_connections),
			min_streams: strToInt(node.multiplex_min_streams),
			max_streams: strToInt(node.multiplex_max_streams),
			padding: strToBool(node.multiplex_padding),
			brutal: (node.multiplex_brutal === '1') ? {
				enabled: true,
				up_mbps: strToInt(node.multiplex_brutal_up),
				down_mbps: strToInt(node.multiplex_brutal_down)
			} : null
		} : null,
		tls: (node.tls === '1') ? {
			enabled: true,
			server_name: node.tls_sni,
			insecure: strToBool(node.tls_insecure),
			alpn: node.tls_alpn,
			min_version: node.tls_min_version,
			max_version: node.tls_max_version,
			cipher_suites: node.tls_cipher_suites,
			certificate_path: node.tls_cert_path,
			ech: (node.tls_ech === '1') ? {
				enabled: true,
				config: node.tls_ech_config,
				config_path: node.tls_ech_config_path
			} : null,
			utls: !isEmpty(node.tls_utls) ? {
				enabled: true,
				fingerprint: node.tls_utls
			} : null,
			reality: (node.tls_reality === '1') ? {
				enabled: true,
				public_key: node.tls_reality_public_key,
				short_id: node.tls_reality_short_id
			} : null
		} : null,
		transport: !isEmpty(node.transport) ? {
			type: node.transport,
			host: node.http_host || node.httpupgrade_host,
			path: node.http_path || node.ws_path,
			headers: node.ws_host ? {
				Host: node.ws_host
			} : null,
			method: node.http_method,
			max_early_data: strToInt(node.websocket_early_data),
			early_data_header_name: node.websocket_early_data_header,
			service_name: node.grpc_servicename,
			idle_timeout: strToTime(node.http_idle_timeout),
			ping_timeout: strToTime(node.http_ping_timeout),
			permit_without_stream: strToBool(node.grpc_permit_without_stream)
		} : null,
		udp_over_tcp: (node.udp_over_tcp === '1') ? {
			enabled: true,
			version: strToInt(node.udp_over_tcp_version)
		} : null,
		tcp_fast_open: strToBool(node.tcp_fast_open),
		tcp_multi_path: strToBool(node.tcp_multi_path),
		udp_fragment: strToBool(node.udp_fragment),
		network_namespace: node.network_namespace
	};

	return outbound;
}

function is_endpoint(type) {
	return type in ['wireguard', 'openconnect', 'openvpn'];
}

function get_outbound(cfg) {
	if (isEmpty(cfg))
		return null;

	if (type(cfg) === 'array') {
		if ('any-out' in cfg)
			return 'any';

		let outbounds = [];
		for (let i in cfg)
			push(outbounds, get_outbound(i));
		return outbounds;
	} else {
		switch (cfg) {
		case 'block-out':
		case 'direct-out':
			return cfg;
		default:
			const node = uci.get(uciconfig, cfg, 'node');
			if (isEmpty(node))
				die(sprintf("%s's node is missing, please check your configuration.", cfg));
			else if (node === 'urltest')
				return 'cfg-' + cfg + '-out';
			else
				return 'cfg-' + node + '-out';
		}
	}
}

function get_resolver(cfg) {
	if (isEmpty(cfg))
		return null;

	switch (cfg) {
	case 'default-dns':
	case 'system-dns':
		return cfg;
	default:
		return 'cfg-' + cfg + '-dns';
	}
}

function get_ruleset(cfg) {
	if (isEmpty(cfg))
		return null;

	let rules = [];
	for (let i in cfg)
		push(rules, isEmpty(i) ? null : 'cfg-' + i + '-rule');
	return rules;
}
/* Config helper end */

const config = {};

const http_client_tags = {};
function get_http_client(outbound) {
	if (isEmpty(outbound))
		return null;

	const tag = 'http-' + outbound;
	if (!(tag in http_client_tags)) {
		http_client_tags[tag] = true;
		if (isEmpty(config.http_clients))
			config.http_clients = [];
		push(config.http_clients, {
			tag: tag,
			detour: outbound
		});
	}

	return tag;
}

/* Log */
config.log = {
	disabled: false,
	level: log_level,
	output: RUN_DIR + '/sing-box-c.log',
	timestamp: true
};

/* NTP */
if (!isEmpty(ntp_server))
	config.ntp = {
		enabled: true,
		server: ntp_server,
		detour: 'direct-out',
		domain_resolver: 'default-dns',
	};

/* DNS start */
/* Default settings */
config.dns = {
	servers: [
		{
			tag: 'default-dns',
			type: 'udp',
			server: wan_dns,
			detour: self_mark ? 'direct-out' : null
		},
		{
			tag: 'system-dns',
			type: 'local',
			detour: self_mark ? 'direct-out' : null
		}
	],
	rules: [],
	reverse_mapping: custom_reverse_mapping ? true : null,
	strategy: dns_default_strategy,
	disable_cache: strToBool(dns_disable_cache),
	disable_expire: strToBool(dns_disable_cache_expire),
	client_subnet: dns_client_subnet
};

if (!isEmpty(main_node)) {
	/* Main DNS */
	push(config.dns.servers, {
		tag: 'main-dns',
		domain_resolver: {
			server: 'default-dns',
			strategy: (ipv6_support !== '1') ? 'ipv4_only' : null
		},
		detour: 'main-out',
		...parse_dnsserver(dns_server, 'tcp')
	});
	config.dns.final = 'main-dns';

	if (length(direct_domain_list))
		push(config.dns.rules, {
			rule_set: 'direct-domain',
			action: 'route',
			server: (routing_mode === 'bypass_mainland_china') ? 'china-dns' : 'default-dns'
		});

	/* Filter out SVCB/HTTPS queries for "exquisite" Apple devices */
	if (routing_mode === 'gfwlist' || length(proxy_domain_list))
		push(config.dns.rules, {
			rule_set: (routing_mode !== 'gfwlist') ? 'proxy-domain' : null,
			query_type: [64, 65],
			action: 'reject'
		});

	if (routing_mode === 'bypass_mainland_china') {
		push(config.dns.servers, {
			tag: 'china-dns',
			domain_resolver: {
				server: 'default-dns',
				strategy: 'prefer_ipv6'
			},
			detour: self_mark ? 'direct-out' : null,
			...parse_dnsserver(china_dns_server)
		});

		if (length(proxy_domain_list))
			push(config.dns.rules, {
				rule_set: 'proxy-domain',
				action: 'route',
				server: 'main-dns'
			});

		push(config.dns.rules, {
			rule_set: 'geosite-cn',
			action: 'route',
			server: 'china-dns'
		});
		push(config.dns.rules, {
			type: 'logical',
			mode: 'and',
			rules: [
				{
					rule_set: 'geosite-noncn',
					invert: true
				},
				{
					rule_set: 'geoip-cn'
				}
			],
			action: 'route',
			server: 'china-dns'
		});
	}
} else if (!isEmpty(default_outbound)) {
	/* Keep dnsmasq's local zones ahead of custom DNS rules. */
	uci.load('dhcp');
	let local_domains = [];
	for (let domain in split(uci.get('dhcp', '@dnsmasq[0]', 'local') || '', '/'))
		if (length(domain))
			push(local_domains, domain);
	let local_domain = uci.get('dhcp', '@dnsmasq[0]', 'domain');
	if (!isEmpty(local_domain) && index(local_domains, local_domain) < 0)
		push(local_domains, local_domain);
	if (length(local_domains)) {
		push(config.dns.servers, {
			tag: 'dnsmasq-local',
			type: 'udp',
			server: '127.0.0.1',
			server_port: int(uci.get('dhcp', '@dnsmasq[0]', 'port') || '53')
		});
		push(config.dns.rules, {
			domain_suffix: local_domains,
			action: 'route',
			server: 'dnsmasq-local'
		});
	}

	/* Retain the server while draining saved mappings after disabling issuance. */
	if (fakeip.active)
		push(config.dns.servers, {
			tag: 'fakeip-dns', type: 'fakeip', inet4_range: fakeip.range
		});

	if (fakeip.enabled) {
		let count = 0;
		uci.foreach(uciconfig, 'fakeip_rule', (cfg) => {
			if (cfg.enabled !== '1')
				return;
			if (isEmpty(cfg.domain) && isEmpty(cfg.domain_suffix) &&
			    isEmpty(cfg.domain_regex) && isEmpty(cfg.rule_set))
				die('Fake-IP rules require a domain matcher.\n');
			const matcher = {
				domain: cfg.domain, domain_suffix: cfg.domain_suffix,
				domain_regex: cfg.domain_regex, rule_set: get_ruleset(cfg.rule_set)
			};
			/* Domain-only rule sets must not contain response IP filters. */
			push(config.dns.rules, {
				...matcher, query_type: ['A'], action: 'route', server: 'fakeip-dns',
				rewrite_ttl: fakeip.ttl
			});
			push(config.dns.rules, {
				...matcher, query_type: ['AAAA', 'HTTPS', 'SVCB'],
				action: 'predefined', rcode: 'NOERROR'
			});
			count++;
		});
		if (!count)
			die('Enable at least one Fake-IP rule before enabling Fake-IP.\n');
	}

	/* DNS servers */
	uci.foreach(uciconfig, ucidnsserver, (cfg) => {
		if (cfg.enabled !== '1')
			return;
		if (cfg.type in ['openconnect', 'openvpn'] && isEmpty(cfg.endpoint))
			die(sprintf("DNS server '%s' requires a VPN endpoint.", cfg.label || cfg['.name']));
		if (cfg.type in ['openconnect', 'openvpn']) {
			const endpoint = uci.get_all(uciconfig, cfg.endpoint) || {};
			if (endpoint.type !== cfg.type)
				die(sprintf("DNS server '%s' must reference an endpoint of type %s.", cfg.label || cfg['.name'], cfg.type));
		}
		if (cfg.type in ['openconnect', 'openvpn'] && !~index(dns_vpn_endpoints, cfg.endpoint))
			push(dns_vpn_endpoints, cfg.endpoint);

		let outbound = get_outbound(cfg.outbound);
		if (outbound === 'direct-out' && isEmpty(self_mark))
			outbound = null;

		push(config.dns.servers, {
			tag: 'cfg-' + cfg['.name'] + '-dns',
			type: cfg.type,
			endpoint: (cfg.type in ['openconnect', 'openvpn']) ? 'cfg-' + cfg.endpoint + '-out' : null,
			accept_default_resolvers: (cfg.type in ['openconnect', 'openvpn']) ? strToBool(cfg.accept_default_resolvers) : null,
			accept_search_domain: (cfg.type === 'openconnect') ? strToBool(cfg.accept_search_domain) : null,
			server: (cfg.type in ['openconnect', 'openvpn']) ? null : cfg.server,
			server_port: strToInt(cfg.server_port),
			path: cfg.path,
			headers: cfg.headers,
			tls: cfg.tls_sni ? {
				enabled: true,
				server_name: cfg.tls_sni
			} : null,
			domain_resolver: (cfg.address_resolver || cfg.address_strategy) ? {
				server: get_resolver(cfg.address_resolver || dns_default_server),
				strategy: cfg.address_strategy
			} : null,
			detour: outbound
		});
	});

	/* DNS rules */
	uci.foreach(uciconfig, ucidnsrule, (cfg) => {
		if (cfg.enabled !== '1')
			return;

		const response_match = !isEmpty(cfg.ip_cidr) || cfg.ip_is_private === '1' || cfg.match_response === '1';
		if (response_match && cfg.action !== 'route')
			die(sprintf("DNS rule '%s' matches DNS responses and must use the Route action.", cfg.label || cfg['.name']));
		if (response_match && isEmpty(cfg.evaluate_server))
			die(sprintf("DNS rule '%s' matches DNS responses and requires an evaluation server.", cfg.label || cfg['.name']));
		if (response_match && !isEmpty(cfg.rule_set) && cfg.match_response !== '1')
			die(sprintf("DNS rule '%s' combines a rule set with response IP filters. Enable Match DNS response and select an evaluation server, or split it into query and response rules.", cfg.label || cfg['.name']));
		if (!isEmpty(cfg.domain_strategy))
			die(sprintf("DNS rule '%s' uses the removed per-rule domain strategy. Move it to DNS settings or split the DNS server configuration.", cfg.label || cfg['.name']));

		if (response_match) {
			push(config.dns.rules, {
				ip_version: strToInt(cfg.ip_version), query_type: parse_dnsquery(cfg.query_type), network: cfg.network,
				protocol: cfg.protocol, domain: cfg.domain, domain_suffix: cfg.domain_suffix,
				domain_keyword: cfg.domain_keyword, domain_regex: cfg.domain_regex,
				port: parse_port(cfg.port), port_range: cfg.port_range,
				source_ip_cidr: cfg.source_ip_cidr, source_ip_is_private: strToBool(cfg.source_ip_is_private),
				source_port: parse_port(cfg.source_port), source_port_range: cfg.source_port_range,
				process_name: cfg.process_name, process_path: cfg.process_path,
				process_path_regex: cfg.process_path_regex, user: cfg.user,
				rule_set: (cfg.match_response === '1') ? null : get_ruleset(cfg.rule_set),
				rule_set_ip_cidr_match_source: strToBool(cfg.rule_set_ip_cidr_match_source),
				invert: strToBool(cfg.invert), action: 'evaluate', server: get_resolver(cfg.evaluate_server),
				disable_cache: strToBool(cfg.dns_disable_cache),
				rewrite_ttl: strToInt(cfg.rewrite_ttl), client_subnet: cfg.client_subnet
			});

			push(config.dns.rules, {
				match_response: true, ip_cidr: cfg.ip_cidr, ip_is_private: strToBool(cfg.ip_is_private),
				rule_set: (cfg.match_response === '1') ? get_ruleset(cfg.rule_set) : null,
				action: 'route', server: get_resolver(cfg.server),
				disable_cache: strToBool(cfg.dns_disable_cache), rewrite_ttl: strToInt(cfg.rewrite_ttl),
				client_subnet: cfg.client_subnet
			});
			return;
		}

		push(config.dns.rules, {
			ip_version: strToInt(cfg.ip_version),
			query_type: parse_dnsquery(cfg.query_type),
			network: cfg.network,
			protocol: cfg.protocol,
			domain: cfg.domain,
			domain_suffix: cfg.domain_suffix,
			domain_keyword: cfg.domain_keyword,
			domain_regex: cfg.domain_regex,
			port: parse_port(cfg.port),
			port_range: cfg.port_range,
			source_ip_cidr: cfg.source_ip_cidr,
			source_ip_is_private: strToBool(cfg.source_ip_is_private),
			source_port: parse_port(cfg.source_port),
			source_port_range: cfg.source_port_range,
			process_name: cfg.process_name,
			process_path: cfg.process_path,
			process_path_regex: cfg.process_path_regex,
			user: cfg.user,
			rule_set: get_ruleset(cfg.rule_set),
			rule_set_ip_cidr_match_source: strToBool(cfg.rule_set_ip_cidr_match_source),
			invert: strToBool(cfg.invert),
			outbound: get_outbound(cfg.outbound),
			action: cfg.action,
			server: get_resolver(cfg.server),
			disable_cache: strToBool(cfg.dns_disable_cache),
			rewrite_ttl: strToInt(cfg.rewrite_ttl),
			client_subnet: cfg.client_subnet,
			method: cfg.reject_method,
			no_drop: strToBool(cfg.reject_no_drop),
			rcode: cfg.predefined_rcode,
			answer: cfg.predefined_answer,
			ns: cfg.predefined_ns,
			extra: cfg.predefined_extra
		});
	});

	if (isEmpty(config.dns.rules))
		config.dns.rules = null;

	config.dns.final = get_resolver(dns_default_server);
}
/* DNS end */

/* Inbound start */
config.inbounds = [];
config.services = [];
config.network_namespaces = [];

uci.foreach(uciconfig, 'network_namespace', (cfg) => {
	if (cfg.enabled === '1' && (cfg.type === 'unshare' || !isEmpty(cfg.path)))
		push(config.network_namespaces, {
			type: cfg.type || 'default',
			tag: cfg.tag || cfg['.name'],
			path: (cfg.type || 'default') === 'default' ? cfg.path : null,
			pid_file: (cfg.type === 'unshare') ? cfg.pid_file : null
		});
});

push(config.inbounds, {
	type: 'direct',
	tag: 'dns-in',
	listen: '::',
	listen_port: int(dns_port)
});

push(config.inbounds, {
	type: 'mixed',
	tag: 'mixed-in',
	listen: '::',
	listen_port: int(mixed_port),
	udp_timeout: strToTime(udp_timeout),
	set_system_proxy: false
});

if (match(proxy_mode, /redirect/))
	push(config.inbounds, {
		type: 'redirect',
		tag: 'redirect-in',

		listen: '::',
		listen_port: int(redirect_port)
	});
if (match(proxy_mode, /tproxy/))
	push(config.inbounds, {
		type: 'tproxy',
		tag: 'tproxy-in',

		listen: '::',
		listen_port: int(tproxy_port),
		network: 'udp',
		udp_timeout: strToTime(udp_timeout)
	});
if (match(proxy_mode, /tun/))
	push(config.inbounds, {
		type: 'tun',
		tag: 'tun-in',

		interface_name: tun_name,
		address: (ipv6_support === '1') ? [tun_addr4, tun_addr6] : [tun_addr4],
		mtu: strToInt(tun_mtu),
		auto_route: false,
		endpoint_independent_nat: strToBool(endpoint_independent_nat),
		udp_timeout: strToTime(udp_timeout),
		stack: tcpip_stack
	});
/* Inbound end */

/* Outbound start */
config.endpoints = [];

/* Default outbounds */
config.outbounds = [
	{
		type: 'direct',
		tag: 'direct-out',
		routing_mark: strToInt(self_mark)
	},
	{
		type: 'block',
		tag: 'block-out'
	}
];

/* Main outbounds */
if (!isEmpty(main_node)) {
	let urltest_nodes = [];

	if (main_node === 'urltest') {
		const main_urltest_nodes = uci.get(uciconfig, ucimain, 'main_urltest_nodes') || [];
		const main_urltest_interval = uci.get(uciconfig, ucimain, 'main_urltest_interval');
		const main_urltest_tolerance = uci.get(uciconfig, ucimain, 'main_urltest_tolerance');

		push(config.outbounds, {
			type: 'urltest',
			tag: 'main-out',
			outbounds: map(main_urltest_nodes, (k) => `cfg-${k}-out`),
			interval: strToTime(main_urltest_interval),
			tolerance: strToInt(main_urltest_tolerance),
			idle_timeout: (strToInt(main_urltest_interval) > 1800) ? `${main_urltest_interval * 2}s` : null,
		});
		urltest_nodes = main_urltest_nodes;
	} else {
		const main_node_cfg = uci.get_all(uciconfig, main_node) || {};
		if (is_endpoint(main_node_cfg.type)) {
			push(config.endpoints, generate_endpoint(main_node_cfg));
			config.endpoints[length(config.endpoints)-1].tag = 'main-out';
		} else {
			push(config.outbounds, generate_outbound(main_node_cfg));
			config.outbounds[length(config.outbounds)-1].tag = 'main-out';
		}
	}

	if (main_udp_node === 'urltest') {
		const main_udp_urltest_nodes = uci.get(uciconfig, ucimain, 'main_udp_urltest_nodes') || [];
		const main_udp_urltest_interval = uci.get(uciconfig, ucimain, 'main_udp_urltest_interval');
		const main_udp_urltest_tolerance = uci.get(uciconfig, ucimain, 'main_udp_urltest_tolerance');

		push(config.outbounds, {
			type: 'urltest',
			tag: 'main-udp-out',
			outbounds: map(main_udp_urltest_nodes, (k) => `cfg-${k}-out`),
			interval: strToTime(main_udp_urltest_interval),
			tolerance: strToInt(main_udp_urltest_tolerance),
			idle_timeout: (strToInt(main_udp_urltest_interval) > 1800) ? `${main_udp_urltest_interval * 2}s` : null,
		});
		urltest_nodes = [...urltest_nodes, ...filter(main_udp_urltest_nodes, (l) => !~index(urltest_nodes, l))];
	} else if (dedicated_udp_node) {
		const main_udp_node_cfg = uci.get_all(uciconfig, main_udp_node) || {};
		if (is_endpoint(main_udp_node_cfg.type)) {
			push(config.endpoints, generate_endpoint(main_udp_node_cfg));
			config.endpoints[length(config.endpoints)-1].tag = 'main-udp-out';
		} else {
			push(config.outbounds, generate_outbound(main_udp_node_cfg));
			config.outbounds[length(config.outbounds)-1].tag = 'main-udp-out';
		}
	}

	for (let i in urltest_nodes) {
		const urltest_node = uci.get_all(uciconfig, i) || {};
		if (is_endpoint(urltest_node.type)) {
			push(config.endpoints, generate_endpoint(urltest_node));
			config.endpoints[length(config.endpoints)-1].tag = 'cfg-' + i + '-out';
		} else {
			push(config.outbounds, generate_outbound(urltest_node));
			config.outbounds[length(config.outbounds)-1].tag = 'cfg-' + i + '-out';
		}
	}
} else if (!isEmpty(default_outbound)) {
	let urltest_nodes = [],
	    routing_nodes = [];

	uci.foreach(uciconfig, uciroutingnode, (cfg) => {
		if (cfg.enabled !== '1')
			return;

		if (cfg.node === 'urltest') {
			push(config.outbounds, {
				type: 'urltest',
				tag: 'cfg-' + cfg['.name'] + '-out',
				outbounds: map(cfg.urltest_nodes, (k) => `cfg-${k}-out`),
				url: cfg.urltest_url,
				interval: strToTime(cfg.urltest_interval),
				tolerance: strToInt(cfg.urltest_tolerance),
				idle_timeout: strToTime(cfg.urltest_idle_timeout),
				interrupt_exist_connections: strToBool(cfg.urltest_interrupt_exist_connections)
			});
			urltest_nodes = [...urltest_nodes, ...filter(cfg.urltest_nodes, (l) => !~index(urltest_nodes, l))];
		} else {
			const outbound = uci.get_all(uciconfig, cfg.node) || {};
			if (is_endpoint(outbound.type)) {
				push(config.endpoints, generate_endpoint(outbound));
				config.endpoints[length(config.endpoints)-1].bind_interface = cfg.bind_interface;
				config.endpoints[length(config.endpoints)-1].detour = get_outbound(cfg.outbound);
				if (cfg.domain_resolver)
					config.endpoints[length(config.endpoints)-1].domain_resolver = {
						server: get_resolver(cfg.domain_resolver),
						strategy: cfg.domain_strategy
					};
			} else {
				push(config.outbounds, generate_outbound(outbound));
				config.outbounds[length(config.outbounds)-1].bind_interface = cfg.bind_interface;
				config.outbounds[length(config.outbounds)-1].detour = get_outbound(cfg.outbound);
				if (cfg.domain_resolver)
					config.outbounds[length(config.outbounds)-1].domain_resolver = {
						server: get_resolver(cfg.domain_resolver),
						strategy: cfg.domain_strategy
					};
			}
			push(routing_nodes, cfg.node);
		}
	});

	for (let i in filter(urltest_nodes, (l) => !~index(routing_nodes, l))) {
		const urltest_node = uci.get_all(uciconfig, i) || {};
		if (is_endpoint(urltest_node.type))
			push(config.endpoints, generate_endpoint(urltest_node));
		else
			push(config.outbounds, generate_outbound(urltest_node));
	}
}

/* VPN endpoints referenced only by pushed-DNS servers still need a config entry. */
for (let i in dns_vpn_endpoints) {
	const endpoint = uci.get_all(uciconfig, i) || {};
	const tag = 'cfg-' + i + '-out';
	if (!(endpoint.type in ['openconnect', 'openvpn']))
		die(sprintf("DNS server references '%s', which is not an OpenConnect or OpenVPN endpoint.", i));
	if (length(filter(config.endpoints, (cfg) => cfg.tag === tag)) === 0)
		push(config.endpoints, generate_endpoint(endpoint));
}

if (isEmpty(config.endpoints))
	config.endpoints = null;
if (isEmpty(config.network_namespaces))
	config.network_namespaces = null;
/* Outbound end */

/* Routing rules start */
/* Default settings */
config.route = {
	rules: [
		{
			inbound: 'dns-in',
			action: 'hijack-dns'
		}
	],
	rule_set: [],
	auto_detect_interface: isEmpty(default_interface) ? true : null,
	default_interface: default_interface
};
config.route.default_http_client = get_http_client(!isEmpty(main_node) ? 'main-out' :
	(default_outbound !== 'nil' ? get_outbound(default_outbound) : null));

if (api_enabled)
	push(config.services, {
		type: 'api',
		listen: uci.get(uciconfig, ucimain, 'api_listen') || '127.0.0.1',
		listen_port: strToInt(uci.get(uciconfig, ucimain, 'api_port')) || 9090,
		secret: uci.get(uciconfig, ucimain, 'api_secret'),
		access_control_allow_origin: uci.get(uciconfig, ucimain, 'api_access_control_allow_origin'),
		access_control_allow_private_network: strToBool(uci.get(uciconfig, ucimain, 'api_access_control_allow_private_network')),
		dashboard: (uci.get(uciconfig, ucimain, 'api_dashboard') === '1') ? {
			enabled: true,
			path: uci.get(uciconfig, ucimain, 'api_dashboard_path'),
			download_url: uci.get(uciconfig, ucimain, 'api_dashboard_download_url'),
			update_interval: uci.get(uciconfig, ucimain, 'api_dashboard_update_interval')
		} : null
	});

/* Preserve recovered domains for the first custom-rule pass before sniffing. */
if (!custom_domain_routing)
	push(config.route.rules, {
		action: 'sniff'
	});

/* Routing rules */
if (!isEmpty(main_node)) {
	/* Avoid DNS loop */
	config.route.default_domain_resolver = {
		action: 'route',
		server: (routing_mode === 'bypass_mainland_china') ? 'china-dns' : 'default-dns',
		strategy: (ipv6_support !== '1') ? 'prefer_ipv4' : null
	};

	/* Direct list */
	if (length(direct_domain_list))
		push(config.route.rules, {
			rule_set: 'direct-domain',
			action: 'route',
			outbound: 'direct-out'
		});

	/* Main UDP out */
	if (dedicated_udp_node)
		push(config.route.rules, {
			network: 'udp',
			action: 'route',
			outbound: 'main-udp-out'
		});

	config.route.final = 'main-out';

	/* Rule set */
	/* Direct list */
	if (length(direct_domain_list))
		push(config.route.rule_set, {
			type: 'inline',
			tag: 'direct-domain',
			rules: [
				{
					domain_keyword: direct_domain_list,
				}
			]
		});

	/* Proxy list */
	if (length(proxy_domain_list))
		push(config.route.rule_set, {
			type: 'inline',
			tag: 'proxy-domain',
			rules: [
				{
					domain_keyword: proxy_domain_list,
				}
			]
		});

	if (routing_mode === 'bypass_mainland_china') {
		push(config.route.rule_set, {
			type: 'remote',
			tag: 'geoip-cn',
			format: 'binary',
			url: 'https://fastly.jsdelivr.net/gh/1715173329/IPCIDR-CHINA@rule-set/cn.srs',
			http_client: get_http_client('main-out')
		});
		push(config.route.rule_set, {
			type: 'remote',
			tag: 'geosite-cn',
			format: 'binary',
			url: 'https://fastly.jsdelivr.net/gh/1715173329/sing-geosite@rule-set-unstable/geosite-geolocation-cn.srs',
			http_client: get_http_client('main-out')
		});
		push(config.route.rule_set, {
			type: 'remote',
			tag: 'geosite-noncn',
			format: 'binary',
			url: 'https://fastly.jsdelivr.net/gh/1715173329/sing-geosite@rule-set-unstable/geosite-geolocation-!cn.srs',
			http_client: get_http_client('main-out')
		});
	}

	if (isEmpty(config.route.rule_set))
		config.route.rule_set = null;
} else if (!isEmpty(default_outbound)) {
	config.route.default_domain_resolver = {
		action: 'resolve',
		server: get_resolver(default_outbound_dns)
	};

	if (domain_strategy)
		push(config.route.rules, {
			action: 'resolve',
			strategy: domain_strategy
		});

	uci.foreach(uciconfig, uciroutingrule, (cfg) => {
		if (cfg.enabled !== '1')
			return null;

		push(config.route.rules, {
			ip_version: strToInt(cfg.ip_version),
			protocol: cfg.protocol,
			network: cfg.network,
			domain: cfg.domain,
			domain_suffix: cfg.domain_suffix,
			domain_keyword: cfg.domain_keyword,
			domain_regex: cfg.domain_regex,
			source_ip_cidr: cfg.source_ip_cidr,
			source_ip_is_private: strToBool(cfg.source_ip_is_private),
			ip_cidr: cfg.ip_cidr,
			ip_is_private: strToBool(cfg.ip_is_private),
			source_port: parse_port(cfg.source_port),
			source_port_range: cfg.source_port_range,
			port: parse_port(cfg.port),
			port_range: cfg.port_range,
			process_name: cfg.process_name,
			process_path: cfg.process_path,
			process_path_regex: cfg.process_path_regex,
			user: cfg.user,
			rule_set: get_ruleset(cfg.rule_set),
			rule_set_ip_cidr_match_source: strToBool(cfg.rule_set_ip_cidr_match_source),
			invert: strToBool(cfg.invert),
			action: cfg.action,
			outbound: get_outbound(cfg.outbound),
			override_address: cfg.override_address,
			override_port: strToInt(cfg.override_port),
			udp_disable_domain_unmapping: strToBool(cfg.udp_disable_domain_unmapping),
			udp_connect: strToBool(cfg.udp_connect),
			udp_timeout: strToTime(cfg.udp_timeout),
			tls_fragment: strToBool(cfg.tls_fragment),
			tls_fragment_fallback_delay: strToTime(cfg.tls_fragment_fallback_delay),
			tls_record_fragment: strToBool(cfg.tls_record_fragment)
		});
	});

	if (custom_domain_routing) {
		/*
		 * Prefer Fake-IP and DNS reverse-mapped domains before sniffing. A TLS ClientHello
		 * without SNI clears the sniffed domain in sing-box, so sniff only after
		 * the first custom-rule pass and retry the rules with sniffed metadata.
		 */
		const pre_sniff_rules = [];
		for (let rule in config.route.rules)
			push(pre_sniff_rules, rule);

		push(config.route.rules, {
			action: 'sniff'
		});

		for (let rule in pre_sniff_rules)
			if (rule.inbound !== 'dns-in')
				push(config.route.rules, rule);
	}

	config.route.final = get_outbound(default_outbound);
	/* Rule set */
	uci.foreach(uciconfig, uciruleset, (cfg) => {
		if (cfg.enabled !== '1')
			return null;

		push(config.route.rule_set, {
			type: cfg.type,
			tag: 'cfg-' + cfg['.name'] + '-rule',
			format: cfg.format,
			path: cfg.path,
			url: cfg.url,
			http_client: get_http_client(get_outbound(cfg.outbound)),
			update_interval: cfg.update_interval
		});
	});
}
/* Routing rules end */

/* Experimental start */
if (routing_mode in ['bypass_mainland_china', 'custom']) {
	config.experimental = {
		cache_file: {
			enabled: true,
			path: RUN_DIR + '/cache.db',
			store_fakeip: fakeip.active ? true : null,
			store_dns: strToBool(cache_file_store_dns),
		}
	};
}
/* Experimental end */

system('mkdir -p ' + RUN_DIR);
writefile(RUN_DIR + '/sing-box-c.json', sprintf('%.J\n', removeBlankAttrs(config)));
