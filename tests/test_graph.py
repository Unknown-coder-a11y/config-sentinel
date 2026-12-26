import json
import random

from helpers import make_socket

from configsentinel.discovery import ServiceState
from configsentinel.graph import build_graph, describe

SERVICES = {
    "nginx": ServiceState("nginx", "active"),
    "ssh": ServiceState("ssh", "inactive"),
}


def sockets():
    return [
        make_socket("tcp", "0.0.0.0", 80, "nginx", 1),
        make_socket("tcp", "::", 80, "nginx", 2),
        make_socket("tcp", "0.0.0.0", 22, "sshd", 3),
        make_socket("tcp", "127.0.0.1", 631, "cupsd", 4),
        make_socket("udp", "0.0.0.0", 53, "dnsmasq", 5),
        make_socket("tcp", "0.0.0.0", 53, "dnsmasq", 5),
        make_socket("tcp", "0.0.0.0", 5432, None, None),
    ]


def test_nodes_are_namespaced_and_typed():
    g = build_graph(SERVICES, sockets())
    assert g.nodes["service:nginx"]["kind"] == "service"
    assert g.nodes["service:nginx"]["status"] == "active"
    assert g.nodes["process:cupsd"]["kind"] == "process"
    assert g.nodes["socket:tcp:80"]["kind"] == "socket"


def test_service_owns_its_sockets_and_sshd_maps_to_ssh():
    g = build_graph(SERVICES, sockets())
    assert g.has_edge("service:nginx", "socket:tcp:80")
    assert g.has_edge("service:ssh", "socket:tcp:22")
    assert "process:sshd" not in g


def test_tcp_and_udp_on_the_same_port_are_separate_nodes():
    g = build_graph(SERVICES, sockets())
    assert "socket:tcp:53" in g and "socket:udp:53" in g


def test_binds_are_merged_sorted_and_exposure_is_tracked():
    g = build_graph(SERVICES, sockets())
    assert g.nodes["socket:tcp:80"]["binds"] == ["0.0.0.0", "::"]
    assert g.nodes["socket:tcp:80"]["exposed"] is True
    assert g.nodes["socket:tcp:631"]["exposed"] is False


def test_sockets_without_an_owner_are_not_orphan_nodes():
    g = build_graph(SERVICES, sockets())
    assert "socket:tcp:5432" not in g
    assert all(g.degree(n) > 0 for n in g.nodes if n.startswith("socket:"))


def test_services_without_sockets_are_still_nodes():
    g = build_graph({"nginx": ServiceState("nginx", "unknown")}, [])
    assert list(g.nodes) == ["service:nginx"]


def test_untracked_service_process_becomes_a_process_node():
    g = build_graph({"ssh": ServiceState("ssh", "active")}, [make_socket(port=80, process="nginx")])
    assert "process:nginx" in g and "service:nginx" not in g


def test_building_twice_gives_identical_graphs_with_no_stale_nodes():
    first = build_graph(SERVICES, sockets())
    again = build_graph(SERVICES, [make_socket("tcp", "0.0.0.0", 80, "nginx", 1)])
    assert "process:cupsd" not in again  # nothing carried over from the larger scan
    assert sorted(first.nodes) == sorted(build_graph(SERVICES, sockets()).nodes)


def test_describe_is_independent_of_input_order():
    shuffled = sockets()
    random.Random(7).shuffle(shuffled)
    a = describe(build_graph(SERVICES, sockets()), "service:nginx")
    b = describe(build_graph(SERVICES, shuffled), "service:nginx")
    assert a == b


def test_describe_contains_neighbours_with_attributes():
    d = describe(build_graph(SERVICES, sockets()), "service:nginx")
    assert d["target"] == "service:nginx"
    assert set(d["nodes"]) == {"service:nginx", "socket:tcp:80"}
    assert d["nodes"]["service:nginx"]["status"] == "active"
    assert d["edges"] == [["service:nginx", "socket:tcp:80", "listens_on"]]


def test_describe_is_json_serialisable():
    d = describe(build_graph(SERVICES, sockets()), "socket:tcp:80")
    assert json.loads(json.dumps(d)) == d


def test_describe_unknown_node_is_none():
    assert describe(build_graph(SERVICES, sockets()), "service:nope") is None