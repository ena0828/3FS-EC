"""Read and check the explicit host, endpoint and failure-domain assignment."""
import ipaddress
import json
import re
from pathlib import Path


def host(inventory, name):
    return next(item for item in inventory["hosts"] if item["name"] == name)


def host_for_slot(inventory, slot):
    return next(item for item in inventory["hosts"] if slot in item["slots"])


def validate(inv):
    required = {"version", "cluster_id", "root", "port_base", "user_uid", "user_gid",
                "control", "client", "hosts", "transport"}
    if not isinstance(inv, dict) or set(inv) != required:
        raise ValueError(f"inventory fields must be {sorted(required)}")
    if type(inv["version"]) is not int or inv["version"] != 1 or inv["transport"] != "tcp":
        raise ValueError("expected inventory version 1 and TCP transport")
    def identifier(value):
        return isinstance(value, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,47}", value)
    if not identifier(inv["cluster_id"]) or not isinstance(inv["root"], str) or not re.fullmatch(
            r"/data/ec-labs/[a-zA-Z][a-zA-Z0-9_-]{0,47}", inv["root"]):
        raise ValueError("use a dedicated /data/ec-labs/NAME and a valid cluster_id")
    if not isinstance(inv["hosts"], list) or len(inv["hosts"]) < 2:
        raise ValueError("at least two Linux hosts required")
    if type(inv["port_base"]) is not int or not 1024 <= inv["port_base"] <= 65519:
        raise ValueError("TCP service port interval outside 1024..65535")
    for key in ("user_uid", "user_gid"):
        if type(inv[key]) is not int or not 1 <= inv[key] < 2**32-1:
            raise ValueError(f"invalid non-root {key}")
    names, ips, targets, slots = set(), set(), set(), []
    for item in inv["hosts"]:
        required_host = {"name", "ssh", "ip", "domain", "slots"}
        if not isinstance(item, dict) or not required_host <= set(item) <= required_host | {"interface"}:
            raise ValueError("invalid host fields")
        if not identifier(item["name"]) or not identifier(item["domain"]):
            raise ValueError("invalid host name or domain")
        if not isinstance(item["ssh"], str) or not re.fullmatch(
                r"(?:[a-z_][a-z0-9_-]*@)?[a-zA-Z0-9][a-zA-Z0-9.-]*", item["ssh"]):
            raise ValueError("use a hostname, user@hostname or SSH config alias")
        if "interface" in item and (not isinstance(item["interface"], str) or
                                   not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", item["interface"])):
            raise ValueError("invalid Linux interface")
        if not isinstance(item["ip"], str):
            raise ValueError("expected an IPv4 string")
        ip = ipaddress.IPv4Address(item["ip"])
        if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local or ip.is_reserved:
            raise ValueError("expected a routable cluster IPv4 address")
        if item["name"] in names or str(ip) in ips or item["ssh"] in targets:
            raise ValueError("duplicate name, data address or SSH destination")
        if not isinstance(item["slots"], list) or any(type(s) is not int for s in item["slots"]):
            raise ValueError("slots must contain integer indices")
        names.add(item["name"])
        ips.add(str(ip))
        targets.add(item["ssh"])
        slots.extend(item["slots"])
    if not all(isinstance(inv[k], str) and inv[k] in names for k in ("control","client")):
        raise ValueError("unknown control or client")
    if sorted(slots) != list(range(14)):
        raise ValueError("assign each slot 0 through 13 exactly once")
    if len({h["ip"] for h in inv["hosts"] if any(s < 12 for s in h["slots"])}) < 2:
        raise ValueError("the twelve primary slots must span at least two hosts")
    return inv


def load(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON field: {key}")
            result[key] = value
        return result
    return validate(json.loads(Path(path).read_text(encoding="utf-8-sig"), object_pairs_hook=unique))


def describe(inv):
    counts = {}
    nodes = []
    for slot in range(14):
        h = host_for_slot(inv, slot)
        if slot < 12:
            counts[h["domain"]] = counts.get(h["domain"], 0) + 1
        nodes.append(dict(slot=slot, allocation="primary" if slot < 12 else "spare",
                          node=10001+slot, chain=910001+slot, target=1100001+slot,
                          host=h["name"], domain=h["domain"], ip=h["ip"],
                          port=inv["port_base"]+3+slot))
    worst_pair = sum(sorted(counts.values(), reverse=True)[:2])
    return dict(cluster_id=inv["cluster_id"], transport=inv["transport"], nodes=nodes,
                control=inv["control"], client=inv["client"], primary_slots_by_domain=counts,
                worst_two_declared_domains_lost_slots=worst_pair,
                any_two_declared_storage_domains_decodable=worst_pair <= 2,
                independent_spare_domains=len({n["domain"] for n in nodes if n["slot"] >= 12} - counts.keys()),
                host_domain_evidence="operator declaration; verify against provider/physical inventory")
