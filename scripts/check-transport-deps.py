#!/usr/bin/env python3
"""Verify transport dependency versions and feature isolation in Cargo.lock."""

from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]


def dependencies(package, *features):
    tree = subprocess.check_output(
        [
            "cargo", "tree", "--locked", "-p", package, *features,
            "-e", "normal", "--prefix", "none",
        ],
        cwd=ROOT,
        text=True,
    )
    versions = {}
    for line in tree.splitlines():
        name, version, *_ = line.split()
        versions.setdefault(name, set()).add(version)
    return versions


def require_series(graph, name, series, minimum_patch=0):
    versions = graph.get(name, set())
    prefix = f"v{series}."
    if len(versions) == 1:
        version = next(iter(versions))
        patch = version[len(prefix):].split("+", 1)[0]
        if version.startswith(prefix) and patch.isdecimal() and int(patch) >= minimum_patch:
            return
    raise SystemExit(
        f"Expected one {name} {series}.x (patch >= {minimum_patch}), found {sorted(versions)}"
    )


def require_quion(graph):
    for name in ("quion", "quion-proto", "quion-udp"):
        require_series(graph, name, "0.4", minimum_patch=1)


def quion_only(features):
    graph = dependencies("foctet", "--no-default-features", "--features", features)
    require_quion(graph)
    unexpected = graph.keys() & {"quinn", "quinn-proto", "quinn-udp"}
    if unexpected:
        raise SystemExit(f"Unexpected dependencies for {features}: {sorted(unexpected)}")
    return graph


def main():
    portable = dependencies("foctet-discovery", "--no-default-features")
    forbidden = portable.keys() & {"tokio", "netdev", "worker", "foctet-p2p", "foctet-transport"}
    if forbidden:
        raise SystemExit(f"Unexpected portable dependencies: {sorted(forbidden)}")

    for feature in (
        "discovery", "endpoint", "endpoint-lan", "endpoint-nearby",
        "endpoint-internet", "endpoint-ice-quion", "endpoint-full",
    ):
        graph = dependencies("foctet", "--no-default-features", "--features", feature)
        forbidden = {"foctet-relay", "foctet-sync", "igd-next", "crab_nat", "quinn", "worker"}
        if feature == "discovery":
            forbidden.update({"foctet-endpoint", "netdev", "foctet-p2p", "foctet-transport"})
        if feature not in ("endpoint-ice-quion", "endpoint-full"):
            forbidden.update({"rice-proto", "turn-client-proto"})
        if feature in ("discovery", "endpoint", "endpoint-lan", "endpoint-nearby"):
            forbidden.update({"tokio-tungstenite", "quion", "stun-types"})
        else:
            require_quion(graph)
        if forbidden.intersection(graph):
            raise SystemExit(f"Unexpected {feature} dependencies: {sorted(forbidden.intersection(graph))}")

    native = quion_only("p2p-lan-auto,p2p-ice-quion,relay-client")
    require_series(native, "muxtls", "0.6")
    quion_only("transport-webtrans-quion")

    # Direct and WebTransport adapters must agree on the same Quion types.
    adapters = dependencies("foctet-transport", "--all-features")
    require_quion(adapters)
    require_series(adapters, "webtrans", "0.8")
    require_series(adapters, "websock-proto", "0.7")


if __name__ == "__main__":
    main()
