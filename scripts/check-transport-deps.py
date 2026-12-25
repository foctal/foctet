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


def require_series(graph, name, series):
    versions = graph.get(name, set())
    if len(versions) != 1 or not next(iter(versions)).startswith(f"v{series}."):
        raise SystemExit(f"Expected one {name} {series}.x, found {sorted(versions)}")


def quion_only(features):
    graph = dependencies("foctet", "--no-default-features", "--features", features)
    require_series(graph, "quion", "0.4")
    unexpected = graph.keys() & {"quinn", "quinn-proto", "quinn-udp"}
    if unexpected:
        raise SystemExit(f"Unexpected dependencies for {features}: {sorted(unexpected)}")
    return graph


def main():
    native = quion_only("p2p-lan-auto,p2p-ice-quion,relay-client")
    require_series(native, "muxtls", "0.6")
    quion_only("transport-webtrans-quion")

    # Direct and WebTransport adapters must agree on the same Quion types.
    adapters = dependencies("foctet-transport", "--all-features")
    for name in ("quion", "quion-proto", "quion-udp"):
        require_series(adapters, name, "0.4")
    require_series(adapters, "webtrans", "0.8")
    require_series(adapters, "websock-proto", "0.7")


if __name__ == "__main__":
    main()
