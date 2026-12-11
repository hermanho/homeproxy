#!/usr/bin/ucode
/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2023-2025 ImmortalWrt.org
 */

'use strict';

import { mkstemp, readfile, writefile } from 'fs';
import { isnan } from 'math';
import { connect } from 'ubus';
import { cursor } from 'uci';

import {
	isEmpty, parseURL, strToBool, strToInt, strToTime, executeCommand, shellQuote,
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
	if (isEmpty(cache_file_store_dns))
		cache_file_store_dns = uci.get(uciconfig, ucidnssetting, 'cache_file_store_rdrc');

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

function parse_dnsresponsequery(strquery) {
	const response_codes = [1, 28, 65];
	const response_names = ['A', 'AAAA', 'HTTPS'];
	const query_types = parse_dnsquery(strquery);
	if (isEmpty(query_types))
		return response_names;

	let result = [];
	for (let query_type in query_types)
		if (index(response_codes, query_type) >= 0 || index(response_names, uc(query_type)) >= 0)
			push(result, query_type);

	return result;
}

function generate_endpoint(node) {
	if (type(node) !== 'object' || isEmpty(node))
		return null;

	const endpoint = {
		type: node.type,
		tag: 'cfg-' + node['.name'] + '-out',
		address: node.wireguard_local_address,
		mtu: strToInt(node.wireguard_mtu),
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
		system: (node.type === 'wireguard') ? false : null,
		tcp_fast_open: strToBool(node.tcp_fast_open),
		tcp_multi_path: strToBool(node.tcp_multi_path),
		udp_fragment: strToBool(node.udp_fragment)
	};

	return endpoint;
}

function generate_outbound(node) {
	if (type(node) !== 'object' || isEmpty(node))
		return null;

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
		override_address: node.override_address,
		override_port: strToInt(node.override_port),
		proxy_protocol: strToInt(node.proxy_protocol),
		/* AnyTLS */
		idle_session_check_interval: strToTime(node.anytls_idle_session_check_interval),
		idle_session_timeout: strToTime(node.anytls_idle_session_timeout),
		min_idle_session: strToInt(node.anytls_min_idle_session),
		/* Hysteria (2) */
		hop_interval: strToTime(node.hysteria_hop_interval),
		up_mbps: strToInt(node.hysteria_up_mbps),
		down_mbps: strToInt(node.hysteria_down_mbps),
		obfs: node.hysteria_obfs_type ? {
			type: node.hysteria_obfs_type,
			password: node.hysteria_obfs_password
		} : node.hysteria_obfs_password,
		auth: (node.hysteria_auth_type === 'base64') ? node.hysteria_auth_payload : null,
		auth_str: (node.hysteria_auth_type === 'string') ? node.hysteria_auth_payload : null,
		recv_window_conn: strToInt(node.hysteria_recv_window_conn),
		recv_window: strToInt(node.hysteria_revc_window),
		disable_mtu_discovery: strToBool(node.hysteria_disable_mtu_discovery),
		/* Shadowsocks */
		method: node.shadowsocks_encrypt_method,
		plugin: node.shadowsocks_plugin,
		plugin_opts: node.shadowsocks_plugin_opts,
		/* ShadowTLS / Socks */
		version: (node.type === 'shadowtls') ? strToInt(node.shadowtls_version) : ((node.type === 'socks') ? node.socks_version : null),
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
		udp_fragment: strToBool(node.udp_fragment)
	};

	return outbound;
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

const config = {};

function get_ruleset(cfg) {
	if (isEmpty(cfg))
		return null;

	let rules = [];
	for (let i in cfg)
		push(rules, isEmpty(i) ? null : 'cfg-' + i + '-rule');
	return rules;
}

function inspect_headless_rules(rules, info) {
	for (let rule in rules) {
		if (rule.type === 'logical') {
			inspect_headless_rules(rule.rules || [], info);
			continue;
		}

		if (!isEmpty(rule.ip_cidr) || !isEmpty(rule.ip_set))
			info.has_ip = true;
		if (!isEmpty(rule.query_type))
			info.has_query_type = true;
	}
}

const ruleset_metadata_cache = {};

function executeCommandUnbounded(command) {
	const stdout = mkstemp();
	const stderr = mkstemp();
	const exitcode = system(`${command} >&${stdout.fileno()} 2>&${stderr.fileno()}`);
	stdout.seek(0);
	let output_text = '';
	for (;;) {
		const chunk = stdout.read(65536);
		if (isEmpty(chunk))
			break;
		output_text += chunk;
	}
	stderr.seek(0);
	const error_text = stderr.read(65536) || '';
	stdout.close();
	stderr.close();
	return { exitcode, stdout: output_text, stderr: error_text };
}

function get_ruleset_metadata(names) {
	const info = {
		known: true, has_ip: false, has_query_type: false,
		remote_opaque: false, local_opaque: false
	};
	if (isEmpty(names))
		return info;
	const cache_key = join('\n', names);
	if (ruleset_metadata_cache[cache_key])
		return ruleset_metadata_cache[cache_key];

	for (let name in names) {
		const cfg = uci.get_all(uciconfig, name);
		if (isEmpty(cfg) || cfg.enabled !== '1') {
			info.known = false;
			continue;
		}
		if (cfg.type !== 'local') {
			info.known = false;
			if (cfg.type === 'remote')
				info.remote_opaque = true;
			continue;
		}
		if (!cfg.path || (cfg.format !== 'source' && cfg.format !== 'binary')) {
			info.known = false;
			info.local_opaque = true;
			continue;
		}

		let source_text;
		if (cfg.format === 'binary') {
			const command = '/usr/bin/sing-box rule-set decompile ' +
				shellQuote(cfg.path) + ' -o /dev/stdout';
			const result = executeCommandUnbounded(command);
			if (result.exitcode !== 0 || isEmpty(result.stdout)) {
				info.known = false;
				info.local_opaque = true;
				continue;
			}
			source_text = result.stdout;
		} else {
			source_text = readfile(cfg.path);
		}
		let source;
		try { source = json(source_text); }
		catch (e) { info.known = false; info.local_opaque = true; }
		if (isEmpty(source) || type(source.rules) !== 'array' || isEmpty(source.rules)) {
			info.known = false;
			info.local_opaque = true;
			continue;
		}
		inspect_headless_rules(source.rules, info);
	}

	ruleset_metadata_cache[cache_key] = info;
	return info;
}

function get_ruleset_http_client(outbound_tag) {
	const effective_outbound = outbound_tag || config.route.final || config.outbounds?.[0]?.tag || 'direct-out';
	const tag = 'ruleset-http-' + effective_outbound;
	if (!config.http_clients)
		config.http_clients = [];
	for (let client in config.http_clients)
		if (client.tag === tag)
			return tag;

	let selected_outbound;
	for (let outbound in config.outbounds)
		if (outbound.tag === effective_outbound) {
			selected_outbound = outbound;
			break;
		}

	let native_direct = effective_outbound === 'direct-out';
	if (!native_direct && selected_outbound?.type === 'direct') {
		native_direct = true;
		for (let key in ['routing_mark', 'bind_interface', 'detour', 'domain_resolver',
			'tcp_fast_open', 'tcp_multi_path', 'udp_fragment'])
			if (!isEmpty(selected_outbound[key])) {
				native_direct = false;
				break;
			}
	}

	const client = { tag };
	if (native_direct)
		client.routing_mark = selected_outbound?.routing_mark;
	else
		client.detour = effective_outbound;
	push(config.http_clients, client);
	return tag;
}
/* Config helper end */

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
			server: 'china-dns',
			strategy: 'prefer_ipv6'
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
			server: 'china-dns',
			strategy: 'prefer_ipv6'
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
				...matcher, inbound: 'dns-in', query_type: ['A'], action: 'route', server: 'fakeip-dns',
				rewrite_ttl: fakeip.ttl
			});
			push(config.dns.rules, {
				...matcher, inbound: 'dns-in', query_type: ['AAAA', 'HTTPS', 'SVCB'],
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

		let outbound = get_outbound(cfg.outbound);
		if (outbound === 'direct-out' && isEmpty(self_mark))
			outbound = null;

		push(config.dns.servers, {
			tag: 'cfg-' + cfg['.name'] + '-dns',
			type: cfg.type,
			server: cfg.server,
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
	let modern_dns_rules = fakeip.enabled;
	const dns_rule_set_metadata = {};
	uci.foreach(uciconfig, ucidnsrule, (cfg) => {
		if (cfg.enabled !== '1')
			return;

		const metadata = get_ruleset_metadata(cfg.rule_set);
		dns_rule_set_metadata[cfg['.name']] = metadata;
		if (!isEmpty(parse_dnsquery(cfg.query_type)) ||
		    strToInt(cfg.ip_version) in [4, 6] || strToBool(cfg.rule_set_ip_cidr_match_response) ||
		    strToBool(cfg.rule_set_ip_cidr_match_source) || metadata.has_query_type)
			modern_dns_rules = true;
	});
	let source_context_added = false;

	let preceding_dns_strategy_override = false;
	let pending_dns_route_options = null;
	let flushed_dns_route_options = false;
	uci.foreach(uciconfig, ucidnsrule, (cfg) => {
		if (cfg.enabled !== '1')
			return;

		const action = cfg.action || 'route';
		const has_rule_set = !isEmpty(cfg.rule_set);
		const rule_set_metadata = dns_rule_set_metadata[cfg['.name']] ||
			{ known: false, has_ip: false, has_query_type: false, remote_opaque: false, local_opaque: false };
		const source_ip_set = strToBool(cfg.rule_set_ip_cidr_match_source);
		const explicit_response_ip_set = strToBool(cfg.rule_set_ip_cidr_match_response);
		const response_ip_set = explicit_response_ip_set ||
			(modern_dns_rules && action === 'route' && !source_ip_set &&
			 rule_set_metadata.known && rule_set_metadata.has_ip);
		if (modern_dns_rules && has_rule_set && rule_set_metadata.local_opaque &&
		    !source_ip_set && !explicit_response_ip_set)
			die(sprintf("DNS rule '%s' references a local rule set that could not be inspected for IP CIDRs. Use a readable source file or explicitly select response-IP matching.\n", cfg.label || cfg['.name']));
		if (modern_dns_rules && has_rule_set && rule_set_metadata.remote_opaque &&
		    rule_set_metadata.has_ip && !source_ip_set && !explicit_response_ip_set)
			die(sprintf("DNS rule '%s' combines a locally confirmed IP-CIDR rule set with an opaque remote rule set. Select response-IP matching explicitly to avoid guessing about remote rule content.\n", cfg.label || cfg['.name']));
		if (modern_dns_rules && has_rule_set && rule_set_metadata.remote_opaque &&
		    !source_ip_set && !explicit_response_ip_set)
			warn(sprintf("DNS rule '%s' references remote rule set(s) [%s] whose contents are not inspected; DNS response IP matching is disabled. Review the rule sets and inline selectors before enabling 'Rule set IP CIDR as response IP': mixed domain/IP branches or inline selectors can change DNS matching. Native fetching, detour, and refresh remain enabled.\n", cfg.label || cfg['.name'], join(', ', cfg.rule_set)));
		if (source_ip_set && response_ip_set)
			die(sprintf("DNS rule '%s' cannot enable both source-IP and destination-IP rule-set matching.\n", cfg.label || cfg['.name']));
		if ((source_ip_set || response_ip_set) && !has_rule_set)
			die(sprintf("DNS rule '%s' requires at least one rule set for IP matching.\n", cfg.label || cfg['.name']));
		if (source_ip_set && (!isEmpty(cfg.ip_cidr) || strToBool(cfg.ip_is_private)))
			die(sprintf("DNS rule '%s' combines source-IP rule-set matching with direct destination-IP filters, which cannot be migrated safely.\n", cfg.label || cfg['.name']));
		const has_preceding_strategy_override = preceding_dns_strategy_override;
		if (action === 'route-options' && !isEmpty(cfg.domain_strategy) &&
		    cfg.domain_strategy !== dns_default_strategy)
			preceding_dns_strategy_override = true;

		const rule = {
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
			ip_cidr: cfg.ip_cidr,
			ip_is_private: strToBool(cfg.ip_is_private),
			source_port: parse_port(cfg.source_port),
			source_port_range: cfg.source_port_range,
			process_name: cfg.process_name,
			process_path: cfg.process_path,
			process_path_regex: cfg.process_path_regex,
			user: cfg.user,
			rule_set: get_ruleset(cfg.rule_set),
			rule_set_ip_cidr_match_source: strToBool(cfg.rule_set_ip_cidr_match_source),
			rule_set_ip_cidr_accept_empty: has_rule_set ? strToBool(cfg.rule_set_ip_cidr_accept_empty) : null,
			invert: strToBool(cfg.invert),
			outbound: get_outbound(cfg.outbound),
			action: action,
			server: get_resolver(cfg.server),
			strategy: cfg.domain_strategy,
			disable_cache: strToBool(cfg.dns_disable_cache),
			rewrite_ttl: strToInt(cfg.rewrite_ttl),
			client_subnet: cfg.client_subnet,
			method: cfg.reject_method,
			no_drop: strToBool(cfg.reject_no_drop),
			rcode: cfg.predefined_rcode,
			answer: cfg.predefined_answer,
			ns: cfg.predefined_ns,
			extra: cfg.predefined_extra
		};
		const has_response_filter = !isEmpty(cfg.ip_cidr) || strToBool(cfg.ip_is_private) ||
			rule.rule_set_ip_cidr_accept_empty || response_ip_set;
		const response_query_types = parse_dnsresponsequery(cfg.query_type);
		const lower_route_options = pending_dns_route_options && action === 'route' &&
			modern_dns_rules && has_response_filter && length(response_query_types);
		if (pending_dns_route_options && !lower_route_options) {
			push(config.dns.rules, pending_dns_route_options);
			pending_dns_route_options = null;
			flushed_dns_route_options = true;
		}
		if (flushed_dns_route_options && action === 'route' && modern_dns_rules && has_response_filter)
			die(sprintf("DNS rule '%s' has a response-IP filter after an earlier route-options rule. This option sequence cannot be migrated safely; refusing to replace the running configuration.\n", cfg.label || cfg['.name']));

		const redundant_strategy = modern_dns_rules && !has_preceding_strategy_override &&
			cfg.domain_strategy === dns_default_strategy;

		/* The global DNS strategy already applies to this rule unless an earlier
		 * route-options rule overrides it. Keeping the duplicate legacy option makes
		 * sing-box 1.14 reject configurations containing query_type.
		 */
		if (redundant_strategy)
			rule.strategy = null;

		if (action === 'route-options' && modern_dns_rules && !has_response_filter) {
			if (!isEmpty(rule.strategy))
				die(sprintf("DNS rule '%s' uses route-options strategy before modern response matching; use the DNS global strategy.\n", cfg.label || cfg['.name']));
			pending_dns_route_options = rule;
			return;
		}

		if (modern_dns_rules && !isEmpty(cfg.domain_strategy) && !redundant_strategy) {
			/* An explicit A or AAAA request does not use address-family ordering.
			 * Scope these rules to DNS ingress because 1.14 also applies query_type
			 * to internal lookups, which did not match such rules in 1.13.
			 */
			const per_rule_only_family = cfg.domain_strategy === 'ipv4_only' ? 4 :
				cfg.domain_strategy === 'ipv6_only' ? 6 : null;
			const query_types = parse_dnsquery(cfg.query_type);
			let family_types = { ipv4: [], ipv6: [] };
			let supported_query_types = !isEmpty(query_types);
			for (let query_type in query_types) {
				const query_name = (type(query_type) === 'string') ? uc(query_type) : query_type;
				if (query_name === 'A' || query_name === 1)
					push(family_types.ipv4, query_type);
				else if (query_name === 'AAAA' || query_name === 28)
					push(family_types.ipv6, query_type);
				else
					supported_query_types = false;
			}

			const global_only_family = dns_default_strategy === 'ipv4_only' ? 4 :
				dns_default_strategy === 'ipv6_only' ? 6 : null;
			const preferences = ['prefer_ipv4', 'prefer_ipv6'];
			const simple_strategy_route = action === 'route' &&
				(per_rule_only_family || cfg.domain_strategy in preferences) &&
				!strToInt(cfg.ip_version) && !strToBool(cfg.invert) && !has_response_filter &&
				!has_rule_set && supported_query_types;

			if (simple_strategy_route) {
				const allowed_ipv4 = per_rule_only_family !== 6 ? family_types.ipv4 : [];
				const allowed_ipv6 = per_rule_only_family !== 4 ? family_types.ipv6 : [];
				const allowed_query_types = [...allowed_ipv4, ...allowed_ipv6];
				const blocked_query_types = per_rule_only_family === 4 ? family_types.ipv6 :
					per_rule_only_family === 6 ? family_types.ipv4 : [];
				const global_conflict = (global_only_family === 4 && length(allowed_ipv6)) ||
					(global_only_family === 6 && length(allowed_ipv4));

				/* Modern DNS rules cannot override a global only-family policy with
				 * the legacy per-rule strategy action.
				 */
				if (!global_conflict) {
					rule.strategy = null;
					rule.inbound = 'dns-in';
					if (length(blocked_query_types)) {
						if (length(allowed_query_types)) {
							const allowed_rule = { ...rule };
							allowed_rule.query_type = allowed_query_types;
							push(config.dns.rules, allowed_rule);
						}
						const blocked_rule = { ...rule };
						blocked_rule.query_type = blocked_query_types;
						blocked_rule.action = 'predefined';
						blocked_rule.server = null;
						blocked_rule.disable_cache = null;
						blocked_rule.rewrite_ttl = null;
						blocked_rule.client_subnet = null;
						blocked_rule.method = null;
						blocked_rule.no_drop = null;
						blocked_rule.rcode = 'NOERROR';
						blocked_rule.answer = null;
						blocked_rule.ns = null;
						blocked_rule.extra = null;
						push(config.dns.rules, blocked_rule);
					} else {
						rule.query_type = allowed_query_types;
						push(config.dns.rules, rule);
					}
					return;
				}
			}

			die(sprintf("DNS rule '%s' has a nonredundant domain strategy that cannot be represented safely with this DNS matcher. Use an equivalent global strategy or disable the features that require modern DNS matching.\n", cfg.label || cfg['.name']));
		}

		if (source_ip_set && modern_dns_rules) {
			if (!source_context_added) {
				push(config.dns.servers, { tag: 'local-matching-context', type: 'hosts', path: '/dev/null' });
				push(config.dns.rules, { action: 'evaluate', server: 'local-matching-context', tag: 'local-ip-match-context', disable_cache: true });
				source_context_added = true;
			}
			const source_rule = { ...rule, match_response: 'local-ip-match-context' };
			source_rule.action = action;
			source_rule.server = action === 'route' ? rule.server : null;
			source_rule.rule_set_ip_cidr_match_source = true;
			source_rule.rule_set_ip_cidr_accept_empty = null;
			push(config.dns.rules, source_rule);
			return;
		}

		if (has_response_filter && modern_dns_rules) {
			if (has_rule_set && !response_ip_set &&
			    !(rule_set_metadata.known && !rule_set_metadata.has_ip))
				die(sprintf("DNS rule '%s' combines destination IP matching with a rule set; enable destination-IP rule-set matching only for a pure IP-CIDR set.\n", cfg.label || cfg['.name']));
			const inverted = strToBool(cfg.invert);
			const address_query = { query_type: ['A', 'AAAA', 'HTTPS'] };
			if (!inverted && !length(response_query_types))
				return;
			const domain_matcher = !isEmpty(rule.domain) || !isEmpty(rule.domain_suffix) ||
				!isEmpty(rule.domain_keyword) || !isEmpty(rule.domain_regex);
			const request_matcher = { ...rule };
			for (let key in ['ip_cidr', 'ip_is_private', 'rule_set_ip_cidr_accept_empty',
				'action', 'server', 'strategy', 'disable_cache', 'rewrite_ttl', 'client_subnet',
				'method', 'no_drop', 'rcode', 'answer', 'ns', 'extra', 'invert'])
				request_matcher[key] = null;
			if (response_ip_set || !rule_set_metadata.known || rule_set_metadata.has_ip)
				request_matcher.rule_set = null;

			/* sing-box 1.13 only applies DNS address filters to A, AAAA and HTTPS.
			 * For non-route actions, preserve request-side matching and do not add an
			 * evaluate query; route-options can still continue to a later DNS route.
			 */
			if (action !== 'route') {
				if (response_ip_set)
					die(sprintf("DNS rule '%s' uses destination-IP rule-set matching with a non-route action, which cannot be migrated safely.\n", cfg.label || cfg['.name']));
				let matcher = { ...request_matcher, query_type: response_query_types };
				if (inverted)
					matcher = domain_matcher ? {
						type: 'logical', mode: 'and',
						rules: [address_query, { ...request_matcher, invert: true }]
					} : address_query;
				push(config.dns.rules, {
					...matcher, action: action, disable_cache: rule.disable_cache,
					rewrite_ttl: rule.rewrite_ttl, client_subnet: rule.client_subnet,
					method: rule.method, no_drop: rule.no_drop, rcode: rule.rcode,
					answer: rule.answer, ns: rule.ns, extra: rule.extra
				});
				return;
			}

			const response_tag = 'cfg-' + cfg['.name'] + '-dns-response';
			const accept_empty = response_ip_set && strToBool(cfg.rule_set_ip_cidr_accept_empty);
			const anonymous_response = inverted || accept_empty;
			const untagged_evaluation = anonymous_response;
			const response_context = untagged_evaluation ? true : response_tag;
			let evaluate_matcher = { ...request_matcher, query_type: response_query_types };
			if (inverted) {
				/* Legacy pre-matching defers a destination IP-only condition. A domain
				 * predicate can decide the inverse before the DNS request is sent.
				 */
				evaluate_matcher = address_query;
				if (!response_ip_set && domain_matcher)
					evaluate_matcher = {
						type: 'logical', mode: 'and',
						rules: [address_query, { ...request_matcher, invert: true }]
					};
			}

			let evaluate_branches = [{ matcher: evaluate_matcher, options: null, tag: response_tag }];
			let route_options_matcher = {};
			let has_route_options_matcher = false;
			if (lower_route_options) {
				for (let key in ['query_type', 'domain', 'domain_suffix', 'domain_keyword', 'domain_regex', 'invert'])
					route_options_matcher[key] = pending_dns_route_options[key];
				for (let key in ['ip_version', 'network', 'protocol', 'port', 'port_range', 'source_ip_cidr',
					'source_ip_is_private', 'ip_cidr', 'ip_is_private', 'source_port', 'source_port_range',
					'process_name', 'process_path', 'process_path_regex', 'user', 'rule_set', 'outbound'])
					if (!isEmpty(pending_dns_route_options[key]))
						die(sprintf("DNS rule '%s' has route-options predicates beyond domain/query type before response-IP matching; refusing an ambiguous migration.\n", cfg.label || cfg['.name']));

				has_route_options_matcher = !isEmpty(route_options_matcher.query_type) ||
					!isEmpty(route_options_matcher.domain) || !isEmpty(route_options_matcher.domain_suffix) ||
					!isEmpty(route_options_matcher.domain_keyword) || !isEmpty(route_options_matcher.domain_regex);
				if (inverted || accept_empty)
					die(sprintf("DNS rule '%s' combines route-options with inverted or accept-empty response-IP matching, which cannot be migrated safely.\n", cfg.label || cfg['.name']));
				const with_options_matcher = has_route_options_matcher ? {
					type: 'logical', mode: 'and', rules: [evaluate_matcher, route_options_matcher]
				} : evaluate_matcher;
				evaluate_branches = [{
					matcher: with_options_matcher,
					options: pending_dns_route_options,
					tag: response_tag + '-route-options'
				}];
				if (has_route_options_matcher)
					push(evaluate_branches, {
						matcher: {
							type: 'logical', mode: 'and', rules: [evaluate_matcher, {
								type: 'logical', mode: 'and', rules: [route_options_matcher], invert: true
							}]
						},
						options: null,
						tag: response_tag + '-default'
					});
			}

			for (let branch in evaluate_branches) {
				const evaluate_rule = { ...branch.matcher };
				evaluate_rule.action = 'evaluate';
				evaluate_rule.server = rule.server || get_resolver(dns_default_server || 'default-dns');
				evaluate_rule.tag = untagged_evaluation ? null : branch.tag;
				evaluate_rule.disable_cache = rule.disable_cache || branch.options?.disable_cache;
				evaluate_rule.rewrite_ttl = rule.rewrite_ttl !== null ? rule.rewrite_ttl : branch.options?.rewrite_ttl;
				evaluate_rule.client_subnet = rule.client_subnet || branch.options?.client_subnet;
				push(config.dns.rules, evaluate_rule);

				/* Missing responses must not fall through to another resolver. The explicit
				 * address query types make invert match only an absent evaluated response.
				 */
				const branch_response_context = untagged_evaluation ? true : branch.tag;
				push(config.dns.rules, {
					type: 'logical',
					mode: 'and',
					rules: [branch.matcher, { ...address_query, match_response: branch_response_context, invert: true }],
					action: 'predefined',
					rcode: 'SERVFAIL'
				});
			}

			const response_rule = { ...rule };
			response_rule.match_response = response_context;
			response_rule.query_type = inverted ? rule.query_type : response_query_types;
			if (has_rule_set && rule_set_metadata.known && !rule_set_metadata.has_ip &&
			    !explicit_response_ip_set)
				response_rule.rule_set = null;
			response_rule.action = 'respond';
			response_rule.server = null;
			response_rule.strategy = null;
			response_rule.disable_cache = null;
			response_rule.rewrite_ttl = null;
			response_rule.client_subnet = null;
			response_rule.rule_set_ip_cidr_accept_empty = null;
			response_rule.invert = null;
			if (response_ip_set)
				response_rule.rule_set_ip_cidr_match_source = null;
			if (anonymous_response) {
				let response_matcher = { ...response_rule, action: null };
				if (accept_empty) {
					const empty = { match_response: true, ip_accept_any: true, invert: true };
					const empty_request = { ...request_matcher, query_type: rule.query_type || address_query.query_type };
					response_matcher = {
						type: 'logical', mode: 'or',
						rules: [response_matcher, { type: 'logical', mode: 'and', rules: [empty_request, empty] }]
					};
				}
				response_matcher.invert = inverted;
				push(config.dns.rules, {
					type: 'logical', mode: 'and',
					rules: [evaluate_matcher, response_matcher],
					action: 'respond'
				});
			} else if (lower_route_options) {
				for (let branch in evaluate_branches) {
					const branch_response_rule = { ...response_rule };
					branch_response_rule.match_response = branch.tag;
					push(config.dns.rules, branch_response_rule);
				}
			} else {
				response_rule.match_response = evaluate_branches[0].tag;
				push(config.dns.rules, response_rule);
			}

			if (lower_route_options) {
				const not_evaluated = { type: 'logical', mode: 'and', rules: [evaluate_matcher], invert: true };
				const deferred_route_options = {
					type: 'logical', mode: 'and',
					rules: has_route_options_matcher ? [route_options_matcher, not_evaluated] : [not_evaluated],
					action: 'route-options',
					disable_cache: pending_dns_route_options.disable_cache,
					rewrite_ttl: pending_dns_route_options.rewrite_ttl,
					client_subnet: pending_dns_route_options.client_subnet
				};
				push(config.dns.rules, deferred_route_options);
				pending_dns_route_options = null;
				flushed_dns_route_options = true;
			}
		} else {
			push(config.dns.rules, rule);
		}
	});
	if (pending_dns_route_options)
		push(config.dns.rules, pending_dns_route_options);

	if (isEmpty(config.dns.rules))
		config.dns.rules = null;

	config.dns.final = get_resolver(dns_default_server);
}
/* DNS end */

/* Inbound start */
config.inbounds = [];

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
		if (main_node_cfg.type === 'wireguard') {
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
		if (main_udp_node_cfg.type === 'wireguard') {
			push(config.endpoints, generate_endpoint(main_udp_node_cfg));
			config.endpoints[length(config.endpoints)-1].tag = 'main-udp-out';
		} else {
			push(config.outbounds, generate_outbound(main_udp_node_cfg));
			config.outbounds[length(config.outbounds)-1].tag = 'main-udp-out';
		}
	}

	for (let i in urltest_nodes) {
		const urltest_node = uci.get_all(uciconfig, i) || {};
		if (urltest_node.type === 'wireguard') {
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
			if (outbound.type === 'wireguard') {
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
		if (urltest_node.type === 'wireguard')
			push(config.endpoints, generate_endpoint(urltest_node));
		else
			push(config.outbounds, generate_outbound(urltest_node));
	}
}

if (isEmpty(config.endpoints))
	config.endpoints = null;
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
			download_detour: 'main-out'
		});
		push(config.route.rule_set, {
			type: 'remote',
			tag: 'geosite-cn',
			format: 'binary',
			url: 'https://fastly.jsdelivr.net/gh/1715173329/sing-geosite@rule-set-unstable/geosite-geolocation-cn.srs',
			download_detour: 'main-out'
		});
		push(config.route.rule_set, {
			type: 'remote',
			tag: 'geosite-noncn',
			format: 'binary',
			url: 'https://fastly.jsdelivr.net/gh/1715173329/sing-geosite@rule-set-unstable/geosite-geolocation-!cn.srs',
			download_detour: 'main-out'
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

		const ruleset = {
			type: cfg.type,
			tag: 'cfg-' + cfg['.name'] + '-rule',
			format: cfg.format,
			path: cfg.path,
			url: cfg.url,
			update_interval: cfg.update_interval
		};
		if (cfg.type === 'remote') {
			const explicit_outbound = get_outbound(cfg.outbound);
			if (!isEmpty(explicit_outbound))
				ruleset.http_client = get_ruleset_http_client(explicit_outbound);
			else
				get_ruleset_http_client(null);
		}
		push(config.route.rule_set, ruleset);
	});
	if (!isEmpty(config.http_clients))
		config.route.default_http_client = get_ruleset_http_client(null);
}
/* Routing rules end */

/* Experimental start */
if (routing_mode in ['bypass_mainland_china', 'custom']) {
	config.experimental = {
		cache_file: {
			enabled: true,
			path: RUN_DIR + '/cache.db',
			store_fakeip: fakeip.active ? true : null,
			store_dns: (routing_mode === 'custom') ? strToBool(cache_file_store_dns) : null,
		}
	};
}
/* Experimental end */

system('mkdir -p ' + RUN_DIR);
writefile(ARGV[0] || RUN_DIR + '/sing-box-c.json', sprintf('%.J\n', removeBlankAttrs(config)));
