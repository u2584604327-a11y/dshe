"""Give apktool's unordered annotation pool stable offsets in the staged main DEX."""
import hashlib
import io
import struct
import zlib

from androguard.core.dex import AnnotationItem, DEX, TypeMapItem
from loguru import logger


def canonical_annotations(source):
    # Retain the exact encoded bytes, including visibility, nested values and
    # element order. Only annotation_set_item references point into this pool.
    logger.disable('androguard')
    dex = DEX(source)
    pool = dex.map_list.get_item_type(TypeMapItem.ANNOTATION_ITEM)
    sets = dex.map_list.get_item_type(TypeMapItem.ANNOTATION_SET_ITEM)
    offsets = sorted(item.get_off() for item in pool)
    stream = io.BytesIO(source)
    stream.seek(offsets[-1])
    AnnotationItem(stream, dex.CM)
    end = stream.tell()
    values = {start: source[start:stop] for start, stop in zip(offsets, offsets[1:] + [end])}

    output = bytearray(source)
    relocated = {}
    cursor = offsets[0]
    for old, value in sorted(values.items(), key=lambda pair: pair[1]):
        relocated[old] = cursor
        output[cursor:cursor + len(value)] = value
        cursor += len(value)
    if cursor != end:
        raise ValueError('NEXT_DEX_ANNOTATION_POOL_SIZE')

    for group in sets:
        for index, reference in enumerate(group.get_annotation_off_item()):
            field = group.get_off() + 4 * (index + 1)
            old = reference.get_annotation_off()
            new = relocated[old]
            if (struct.unpack_from('<I', source, field)[0] != old
                    or output[new:new + len(values[old])] != values[old]):
                raise ValueError('NEXT_DEX_ANNOTATION_REFERENCE')
            struct.pack_into('<I', output, field, new)
    output[12:32] = hashlib.sha1(output[32:]).digest()
    struct.pack_into('<I', output, 8, zlib.adler32(output[12:]))
    return bytes(output)
