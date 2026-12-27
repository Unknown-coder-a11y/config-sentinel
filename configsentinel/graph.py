"""Topology graph: which service or process owns which listening socket.

Fixes over v0.1: a fresh graph on every build (no stale nodes), namespaced node
IDs (a service and a process can share a name), TCP and UDP sockets on the same
port kept apart, and deterministic output (no set ordering).
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

import networkx as nx

from .config import service_for_process
from .discovery import ServiceState, Socket


def service_id(name: str) -> str:
    return f"service:{name}"


def build_graph(services: Mapping[str, ServiceState], sockets: Iterable[Socket]) -> nx.DiGraph:
    """Sockets without a known owner are left out; the exposure check reports them."""
    graph = nx.DiGraph()
    for name in sorted(services):
        graph.add_node(service_id(name), kind="service", name=name, status=services[name].status)

    ordered = sorted(
        sockets, key=lambda s: (s.port, s.proto, s.address, s.process or "", s.pid or 0)
    )
    for sock in ordered:
        if sock.process is None:
            continue
        socket_node = f"socket:{sock.proto}:{sock.port}"
        if socket_node not in graph:
            graph.add_node(
                socket_node, kind="socket", proto=sock.proto, port=sock.port,
                binds=[], exposed=False,
            )
        attrs = graph.nodes[socket_node]
        if sock.address not in attrs["binds"]:
            attrs["binds"].append(sock.address)
            attrs["binds"].sort()
        attrs["exposed"] = attrs["exposed"] or sock.exposed

        owner = service_for_process(sock.process)
        if owner is not None and owner in services:
            owner_node = service_id(owner)
        else:
            owner_node = f"process:{sock.process}"
            graph.add_node(owner_node, kind="process", name=sock.process)
        graph.add_edge(owner_node, socket_node, relation="listens_on")
    return graph


def _plain(attrs: Mapping[str, Any]) -> dict[str, Any]:
    return {k: (list(v) if isinstance(v, list) else v) for k, v in attrs.items()}


def describe(graph: nx.DiGraph, node_id: str) -> dict[str, Any] | None:
    """A node and its direct neighbours as plain, sorted, JSON-safe data."""
    if node_id not in graph:
        return None
    ids = {node_id, *graph.predecessors(node_id), *graph.successors(node_id)}
    sub = graph.subgraph(ids)
    return {
        "target": node_id,
        "nodes": {n: _plain(sub.nodes[n]) for n in sorted(ids)},
        "edges": sorted([u, v, data["relation"]] for u, v, data in sub.edges(data=True)),
    }