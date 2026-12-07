# SPDX-License-Identifier: LGPL-2.1-or-later

from pathlib import Path
import struct

root = Path(__file__).resolve().parents[1] / 'fuzz/corpus'
for target in ['parsers', 'gallery', 'images']:
    (root / target).mkdir(parents=True, exist_ok=True)


def make_feature(points):
    header = b'SILF' + bytes([1, 0, 0, 0]) + struct.pack('<I', len(points))
    body = bytearray()
    for idx, (x, y) in enumerate(points):
        desc = [0.0] * 128
        desc[idx % 128] = 1.0  # unit L2 norm (norm^2 == 1.0 <= 1.05)
        body += struct.pack('<5f', x, y, 1.5, 0.0, 1.0)
        body += struct.pack('<128f', *desc)
    return header + bytes(body)


def checksum_le32(data):
    total = sum(data)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFFFFFF


feature = make_feature([(10.0, 10.0)])
feature_2d = make_feature([
    (10.0, 10.0), (26.0, 10.0), (18.0, 18.0),
    (10.0, 26.0), (26.0, 26.0), (34.0, 18.0),
])
rx_ack_head = bytes([0x5A, 0x27, 0x06, 0x01, 0x00, 0x00, 0x00, 0xAA, 0, 0, 0, 0])
rx_ack = rx_ack_head + struct.pack('<I', checksum_le32(rx_ack_head))
tls_cke = bytes([0x16, 0x03, 0x03, 0x00, 0x26, 0x10, 0x00, 0x00, 0x22, 0x00, 0x20]) + bytes(range(32))

(root / 'parsers/feature').write_bytes(feature)
(root / 'parsers/feature-2d').write_bytes(feature_2d)
(root / 'parsers/rx-ack').write_bytes(rx_ack)
(root / 'parsers/tls-cke').write_bytes(tls_cke)
(root / 'gallery/single').write_bytes(struct.pack('<I', len(feature)) + feature)
(root / 'gallery/multi-2d').write_bytes(struct.pack('<I', len(feature_2d)) + feature_2d)
(root / 'gallery/empty-features').write_bytes(struct.pack('<I', 12) + b'SILF' + bytes([1, 0, 0, 0]) + bytes(4))
(root / 'images/pattern').write_bytes(bytes((i * 17 + (i // 64) * 31) % 256 for i in range(5120)))
