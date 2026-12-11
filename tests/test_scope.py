import pytest

from kaa.scope import ScopeError, build_scope


def test_private_network_accepted():
    s = build_scope(["192.168.10.0/24"])
    assert s.contains("192.168.10.7")
    assert not s.contains("192.168.11.7")
    assert "192.168.10.1" in set(s.hosts())


@pytest.mark.parametrize("net", ["8.8.8.0/24", "1.1.1.1/32", "127.0.0.0/8", "169.254.0.0/16"])
def test_public_or_special_refused(net):
    with pytest.raises(ScopeError):
        build_scope([net])


def test_too_large_refused():
    with pytest.raises(ScopeError):
        build_scope(["10.0.0.0/8"], max_hosts=1024)


def test_require_blocks_outside_and_excluded():
    s = build_scope(["192.168.10.0/24"], exclude=["192.168.10.50"])
    s.require("192.168.10.5")
    with pytest.raises(ScopeError):
        s.require("203.0.113.9")
    with pytest.raises(ScopeError):
        s.require("192.168.10.50")
    assert "192.168.10.50" not in set(s.hosts())


def test_invalid_network():
    with pytest.raises(ScopeError):
        build_scope(["not-a-network"])


def _ifaces(monkeypatch, net, ip):
    import ipaddress
    import kaa.scope as sc
    monkeypatch.setattr(sc, "local_interfaces", lambda: [
        sc.LocalInterface("en0", ip, ipaddress.ip_network(net), "02:00:00:00:00:01")])


def test_trusted_network_keeps_matching_interface(monkeypatch):
    _ifaces(monkeypatch, "192.168.4.0/22", "192.168.4.20")
    s = build_scope([], trusted=["192.168.4.0/22"])
    assert s.describe() == ["192.168.4.0/22"]


def test_untrusted_network_is_refused_without_probing(monkeypatch):
    from kaa.scope import UntrustedNetwork
    _ifaces(monkeypatch, "192.168.220.0/22", "192.168.220.9")
    with pytest.raises(UntrustedNetwork):
        build_scope([], trusted=["192.168.4.0/22"])


def test_no_trusted_list_means_every_private_network(monkeypatch):
    _ifaces(monkeypatch, "192.168.220.0/22", "192.168.220.9")
    assert build_scope([]).describe() == ["192.168.220.0/22"]


def test_invalid_trusted_network(monkeypatch):
    _ifaces(monkeypatch, "192.168.4.0/22", "192.168.4.20")
    with pytest.raises(ScopeError):
        build_scope([], trusted=["nope"])


def test_on_trusted_network(monkeypatch):
    from kaa.scope import on_trusted_network
    _ifaces(monkeypatch, "192.168.4.0/22", "192.168.4.20")
    assert on_trusted_network([]) and on_trusted_network(["192.168.4.0/22"])
    assert not on_trusted_network(["192.168.220.0/22"])
    assert not on_trusted_network(["garbage"])
    monkeypatch.setattr("kaa.scope.local_interfaces", lambda: [])
    assert not on_trusted_network([])
