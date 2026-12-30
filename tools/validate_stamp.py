#!/usr/bin/env python3
"""
validate_stamp.py — check a RatTunnel `stamps dump` against the reference
RNS implementation (needs `pip install "rns>=1.6.2"`).

    python tools/validate_stamp.py < dump.txt
    python tools/validate_stamp.py --selftest

Paste the console output of `stamps dump` on stdin: one DEST / MATERIAL /
STAMP group of hex lines per ready slot (lxmf.delivery, and the discovery
destination when discovery is on). Other lines are ignored, so a whole
console capture works.

For each group the script runs the check an RNS 1.6.2 node applies to an
incoming announce,

    RNS.Stamps.stamp_valid(stamp, 23.5, material)

where material = destination_hash (16) + public_key (64) + name_hash (10),
and also confirms that the material really belongs to DEST (the
destination hash recomputed from the public key and name hash in it).
This is the network stamp, not the map-descriptor stamp that
tools/validate_discovery.py checks.

Exit status: 0 all groups valid, 1 any invalid, 2 nothing to check / no RNS.
"""
import sys, argparse, hashlib

try:
    import RNS
    import RNS.Stamps
except ImportError as e:
    print("Reference RNS with network stamps not importable (need rns >= 1.6.2):", e)
    sys.exit(2)

REQUIRED_COST  = 23.5      # RNS 1.6.2 default floor for incoming announces
GENERATED_COST = 25        # RNS_STAMP_COST in include/RNSConfig.h
MATERIAL_LEN   = 90
STAMP_LEN      = 14

# Published test key vectors (see test/test_stamp.cpp). Never use on a node.
SELFTEST = """
DEST fae321c442e3c9bdcd7a3e79d850e03c
MATERIAL fae321c442e3c9bdcd7a3e79d850e03c8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd76ec60bc318e2c0f0d908
STAMP 9e9bd52b18d5d4ab28bcd1e07496
DEST ac55d13727413278d32ec8108bc969d8
MATERIAL ac55d13727413278d32ec8108bc969d88f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd755aa39e85c3e045e9cb1
STAMP 49d49f38838b4639990dc136bfb0
"""
SELFTEST_WEAK = "96fab92a4c1445cef147e12ae01f"


def parse_groups(text):
    """Yield dicts with dest/material/stamp bytes, one per STAMP line."""
    cur = {}
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) != 2 or parts[0] not in ("DEST", "MATERIAL", "STAMP"):
            continue
        try:
            cur[parts[0].lower()] = bytes.fromhex(parts[1])
        except ValueError:
            print(f"  ignoring unparseable {parts[0]} line")
            continue
        if parts[0] == "STAMP":
            yield cur
            cur = {}


def leading_zero_bits(digest):
    return 256 - int.from_bytes(digest, "big").bit_length()


def check(group, index):
    dest, material, stamp = group.get("dest"), group.get("material"), group.get("stamp")
    print(f"── stamp {index} ──")
    if dest is None or material is None or stamp is None:
        print("  FAIL  incomplete group (need DEST, MATERIAL and STAMP lines)")
        return False
    ok = True
    print(f"  dest      {dest.hex()}")
    print(f"  stamp     {stamp.hex()}")
    if len(material) != MATERIAL_LEN or len(stamp) != STAMP_LEN or len(dest) != 16:
        print(f"  FAIL  lengths: dest {len(dest)} (16), material {len(material)} ({MATERIAL_LEN}), stamp {len(stamp)} ({STAMP_LEN})")
        return False

    # material = dest_hash + public_key + name_hash, and dest_hash must be
    # the hash RNS derives from that public key and name hash.
    pub, name_hash = material[16:80], material[80:90]
    identity_hash = hashlib.sha256(pub).digest()[:16]
    derived = hashlib.sha256(name_hash + identity_hash).digest()[:16]
    if material[:16] != dest:
        print("  FAIL  MATERIAL does not start with DEST"); ok = False
    if derived != dest:
        print(f"  FAIL  DEST is not the destination hash of this key and name hash (expected {derived.hex()})"); ok = False
    else:
        aspects = {hashlib.sha256(n.encode()).digest()[:10]: n
                   for n in ("lxmf.delivery", "rnstransport.discovery.interface")}
        print(f"  identity  {identity_hash.hex()}  ({aspects.get(name_hash, 'unknown aspect')})")

    valid = RNS.Stamps.stamp_valid(stamp, REQUIRED_COST, material)
    bits = leading_zero_bits(hashlib.sha256(material + stamp).digest())
    print(f"  value     {bits} leading zero bits")
    print(f"  {'ok  ' if valid else 'FAIL'}  RNS.Stamps.stamp_valid(stamp, {REQUIRED_COST}, material) = {valid}")
    if not valid:
        ok = False
    if bits < GENERATED_COST:
        print(f"  {'note' if valid else 'FAIL'}  below the {GENERATED_COST} bits the firmware searches for")
    return ok


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--selftest", action="store_true", help="check the built-in RNS 1.6.2 vectors instead of stdin")
    args = ap.parse_args()

    print(f"RNS {RNS.__version__}")
    if tuple(int(x) for x in RNS.__version__.split(".")[:3]) < (1, 6, 2):
        print("  warning: checked against RNS 1.6.2; this version is older")

    text = SELFTEST if args.selftest else sys.stdin.read()
    groups = list(parse_groups(text))
    if not groups:
        print("No DEST / MATERIAL / STAMP groups found. Paste the output of `stamps dump`.")
        return 2
    results = [check(g, i + 1) for i, g in enumerate(groups)]

    if args.selftest:
        g = groups[0]
        weak = RNS.Stamps.stamp_valid(bytes.fromhex(SELFTEST_WEAK), REQUIRED_COST, g["material"])
        cross = RNS.Stamps.stamp_valid(groups[1]["stamp"], REQUIRED_COST, g["material"])
        print("── negative checks ──")
        print(f"  {'ok  ' if not weak else 'FAIL'}  weak stamp rejected")
        print(f"  {'ok  ' if not cross else 'FAIL'}  discovery stamp rejected for lxmf.delivery")
        results += [not weak, not cross]

    good = all(results)
    print(f"\n{'ALL VALID' if good else 'INVALID'}: {sum(1 for r in results if r)}/{len(results)} checks passed")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
