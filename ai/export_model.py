#!/usr/bin/env python3
"""Export the EMBER263 LightGBM (hard-negative) booster to the guard's binary format.

Usage: export_model.py MODEL.model OUT.bin
Format (little-endian):
  8 bytes  magic "BEYE1\0\0\0"
  u32 n_trees, u32 n_nodes, u32 n_features, u32 reserved
  u32 roots[n_trees]
  per node (20 bytes): i32 feature (-1 leaf), f32 threshold, i32 left, i32 right, f32 value
"""
import struct, sys
import lightgbm as lgb

MAGIC = b"BEYE1\x00\x00\x00"


def main(src, dst):
    b = lgb.Booster(model_file=src)
    d = b.dump_model()
    nodes = []
    roots = []

    def add(n):
        idx = len(nodes)
        if "split_feature" not in n:
            nodes.append([-1, 0.0, 0, 0, float(n["leaf_value"])])
            return idx
        nodes.append([int(n["split_feature"]), float(n["threshold"]), 0, 0, 0.0])
        l = add(n["left_child"])
        r = add(n["right_child"])
        nodes[idx][2] = l
        nodes[idx][3] = r
        return idx

    for ti in d["tree_info"]:
        roots.append(add(ti["tree_structure"]))
    with open(dst, "wb") as f:
        f.write(MAGIC)
        f.write(struct.pack("<IIII", len(roots), len(nodes), d["max_feature_idx"] + 1, 0))
        f.write(struct.pack("<%dI" % len(roots), *roots))
        for feat, thr, l, r, val in nodes:
            f.write(struct.pack("<if iif".replace(" ", ""), feat, thr, l, r, val))
    print("trees", len(roots), "nodes", len(nodes), "features", d["max_feature_idx"] + 1, "bytes", 8 + 16 + 4 * len(roots) + 20 * len(nodes))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
