#!/usr/bin/ucode
'use strict';
import { readfile } from 'fs';

let old, candidate;
try {
	old = json(readfile(ARGV[0]));
	candidate = json(readfile(ARGV[1]));
} catch (e) { exit(1); }
if (!old || !candidate) exit(1);

function array(value) {
	if (type(value) === 'array') return value;
	return value === null ? [] : [value];
}
function modern(rules) {
	for (let rule in rules || []) {
		if (rule.query_type !== null || rule.ip_version !== null || rule.match_response ||
		    rule.action === 'evaluate' || rule.action === 'respond' || rule.race ||
		    rule.speculative || rule.disable_optimistic_cache || modern(rule.rules)) return true;
	}
	return false;
}
function set_for(config, tag) {
	for (let set in config.route?.rule_set || [])
		if (set.tag === tag && set.type === 'remote') return set;
	return null;
}
function dependencies(config, rules, result) {
	for (let rule in rules || []) {
		if (!rule.match_response) {
			for (let tag in array(rule.rule_set)) {
				let set = set_for(config, tag);
				if (set) push(result, {tag, set});
			}
		}
		dependencies(config, rule.rules, result);
	}
}
let previous = [], next = [];
dependencies(old, old.dns?.rules, previous);
dependencies(candidate, candidate.dns?.rules, next);
for (let dep in next) {
	let found = false;
	for (let prior in previous)
		if (sprintf('%J', dep) === sprintf('%J', prior) &&
		    (!modern(candidate.dns?.rules) || modern(old.dns?.rules))) found = true;
	if (!found) {
		warn(sprintf('Remote DNS rule-set %s has new or changed unverified DNS matching. sing-box check cannot validate remote contents; use Rule set IP CIDR as response IP only for a confirmed compatible set. See https://sing-box.sagernet.org/migration/#migrate-address-filter-fields-to-response-matching\n', dep.tag));
		exit(1);
	}
}
