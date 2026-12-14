/**
 *
 * Copyright (c) 2022-2026 TidesDB Corp. and/or its affiliates.
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
#ifndef __BTREE_INTERNAL_H__
#define __BTREE_INTERNAL_H__

#include <inttypes.h>

#include "base/encoding/compress.h"
#include "base/encoding/serialization.h" /* TDB_SSTABLE_KLOG_STAGE_EXT */
#include "base/keycmp.h"                 /* tdb_key_cmp, the one byte-wise key order */
#include "sstable/btree/btree.h"
#include "xxhash.h"

#define BTREE_ARENA_ALIGNMENT 8

/* the payload length a cached node is stored under. a node is a parsed structure and not a run of
 * bytes, so it has none, while a blob sharing the cache is always stored under its size, and that
 * difference is how a get tells which of the two it was handed */
#define BTREE_NODE_CACHE_PAYLOAD_LEN 0

/* how many internal nodes a descent passes through before it gives up. every level of a tree the
 * builder wrote holds at least twice the nodes of the one above it, so no file it produced is
 * deeper than the bits of an entry count, and a file whose children point back up the tree would
 * otherwise be walked forever */
#define BTREE_MAX_DEPTH 64

/* what a cache lookup for a node found */
#define BTREE_NODE_CACHE_HIT     1
#define BTREE_NODE_CACHE_MISS    0
#define BTREE_NODE_CACHE_FOREIGN (-1)

/* initial entry capacity of a pending leaf during btree construction; the array doubles
 * on overflow so this only sets the smallest meaningful allocation */
#define BTREE_PENDING_LEAF_INITIAL_CAP 64

/* small malloc safety pads added on top of the precomputed est_size in the leaf and
 * internal-node serializers, to absorb any conservative undercount without realloc */
#define BTREE_LEAF_SERIALIZE_SAFETY_PAD     64
#define BTREE_INTERNAL_SERIALIZE_SAFETY_PAD 32

/* fixed-size empty-leaf encoding -- type byte, num_entries=0 varint, prev/next int64 */
#define BTREE_LEAF_EMPTY_BUF_SIZE 32

/* suffix for the temp file uncompressed leaves are staged into before compression */
#define BTREE_LEAF_STAGE_SUFFIX TDB_SSTABLE_KLOG_STAGE_EXT

/* a leaf's sibling links are int64 file offsets, and BTREE_LEAF_LINK_NONE means there is no sibling
 */
#define BTREE_LEAF_LINK_BYTES 8
#define BTREE_LEAF_LINK_NONE  (-1)

/* the two links are rewritten as a pair, so a patch site needs room for both */
#define BTREE_LEAF_LINK_PATCH_BYTES (2 * BTREE_LEAF_LINK_BYTES)

/* the sign-bit shift a zigzag encoding folds a 64-bit signed value with */
#define BTREE_ZIGZAG_SIGN_SHIFT 63

/* the per-entry flags byte in a serialized leaf */
#define BTREE_ENTRY_FLAGS_BYTES 1

/* the node type tag leading a serialized node, and the width of one key indirection table slot */
#define BTREE_NODE_TYPE_BYTES  1
#define BTREE_KEY_OFFSET_BYTES 2

/* the encoded-node block layout written by btree_write_internal_node and btree_compress_one_leaf,
 * repointed by btree_patch_compressed_links, and read back by btree_node_read_with_codec, as
 * [original_size:u32][prev_offset:i64][next_offset:i64][encoded_data]. the sibling links stay in
 * plaintext ahead of the encoded body so a rewrite can repoint a leaf without decoding it. the
 * offsets are derived from the field widths rather than written out, so widening a field moves
 * every one of them together */
#define BTREE_COMPRESSED_NODE_ORIGINAL_SIZE_BYTES 4
#define BTREE_COMPRESSED_NODE_PREV_OFF            BTREE_COMPRESSED_NODE_ORIGINAL_SIZE_BYTES
#define BTREE_COMPRESSED_NODE_NEXT_OFF            (BTREE_COMPRESSED_NODE_PREV_OFF + BTREE_LEAF_LINK_BYTES)
#define BTREE_COMPRESSED_NODE_HEADER_SIZE         (BTREE_COMPRESSED_NODE_NEXT_OFF + BTREE_LEAF_LINK_BYTES)

/**
 * varint encoding utilities
 * uses LEB128-style encoding -- 7 bits per byte, high bit = continuation
 */

/**
 * btree_varint_size
 * returns the size of a varint encoding for a given value
 * @param val the value to encode
 * @return the size of the varint encoding
 */
static inline size_t btree_varint_size(const uint64_t val)
{
    if (val < (1ULL << 7)) return 1;
    if (val < (1ULL << 14)) return 2;
    if (val < (1ULL << 21)) return 3;
    if (val < (1ULL << 28)) return 4;
    if (val < (1ULL << 35)) return 5;
    if (val < (1ULL << 42)) return 6;
    if (val < (1ULL << 49)) return 7;
    if (val < (1ULL << 56)) return 8;
    if (val < (1ULL << 63)) return 9;
    return 10;
}

/**
 * btree_varint_encode
 * encodes a varint value into a buffer
 * @param buf the buffer to encode into
 * @param val the value to encode
 * @return the number of bytes encoded
 */
static inline size_t btree_varint_encode(uint8_t *buf, uint64_t val)
{
    size_t i = 0;
    while (val >= 0x80)
    {
        buf[i++] = (uint8_t)(val | 0x80);
        val >>= 7;
    }
    buf[i++] = (uint8_t)val;
    return i;
}
/**
 * btree_signed_varint_encode
 * encodes a signed integer using zigzag encoding then varint
 * @param buf the buffer to encode into
 * @param val the signed value to encode
 * @return the number of bytes encoded
 */
static inline size_t btree_signed_varint_encode(uint8_t *buf, const int64_t val)
{
    const uint64_t uval = ((uint64_t)val << 1) ^ (uint64_t)(val >> 63);
    return btree_varint_encode(buf, uval);
}

/* bounded LEB128 decode for parsing on-disk (untrusted) node bytes -- a thin adapter over the
 * canonical decoder in compat.h that keeps this module's bytes-consumed convention. returns bytes
 * consumed, or 0 on truncation / overlong encoding so the caller can reject a malformed node. */
static inline size_t btree_varint_decode_bounded(const uint8_t *buf, const uint8_t *end,
                                                 uint64_t *val)
{
    const uint8_t *next = decode_varint64_safe(buf, end, val);
    return next ? (size_t)(next - buf) : 0;
}

static inline size_t btree_signed_varint_decode_bounded(const uint8_t *buf, const uint8_t *end,
                                                        int64_t *val)
{
    uint64_t uval;
    const size_t n = btree_varint_decode_bounded(buf, end, &uval);
    if (n == 0) return 0;
    *val = (int64_t)((uval >> 1) ^ (~(uval & 1) + 1));
    return n;
}

/**
 * btree_compute_prefix_len
 * computes the common prefix length between two keys
 * @param key1 first key data
 * @param len1 length of first key
 * @param key2 second key data
 * @param len2 length of second key
 * @return the number of common prefix bytes
 */
static inline size_t btree_compute_prefix_len(const uint8_t *key1, const size_t len1,
                                              const uint8_t *key2, const size_t len2)
{
    const size_t min_len = (len1 < len2) ? len1 : len2;
    size_t prefix_len = 0;
    while (prefix_len < min_len && key1[prefix_len] == key2[prefix_len])
    {
        prefix_len++;
    }
    return prefix_len;
}

/**
 * btree_pending_leaf_t
 * a leaf node being built during tree construction
 * @param entries array of entry metadata
 * @param keys array of key pointers
 * @param values array of value pointers
 * @param num_entries current number of entries
 * @param capacity maximum capacity of arrays
 * @param current_size current serialized size estimate
 * @param first_key first key in this leaf (for separator)
 * @param first_key_size size of first key
 */
typedef struct btree_pending_leaf_t
{
    btree_entry_t *entries;
    uint8_t **keys;
    uint8_t **values;
    uint32_t num_entries;
    uint32_t capacity;
    size_t current_size;
    uint8_t *first_key;
    size_t first_key_size;
} btree_pending_leaf_t;

/**
 * btree_level_entry_t
 * entry for building internal nodes (separator key + child offset)
 * @param key separator key data
 * @param key_size size of separator key
 * @param child_offset offset of child node in storage
 */
typedef struct btree_level_entry_t
{
    uint8_t *key;
    size_t key_size;
    int64_t child_offset;
} btree_level_entry_t;

/**
 * btree_builder_t
 * builder state for constructing B+tree from sorted data
 * @param bm block manager for storage
 * @param leaf_bm where uncompressed leaves stage -- a temp file when compression is on, so the real
 * klog never keeps the discarded pre-compression copies
 * @param config btree configuration
 * @param current_leaf leaf node currently being built
 * @param first_leaf_offset offset of first leaf in tree
 * @param last_leaf_offset offset of last leaf in tree
 * @param prev_leaf_offset offset of previously written leaf
 * @param leaf_offsets array of all leaf offsets for backpatching
 * @param num_leaf_offsets number of leaf offsets
 * @param leaf_offsets_capacity capacity of leaf_offsets array
 * @param level_entries entries for building internal nodes
 * @param num_level_entries number of level entries
 * @param level_entries_capacity capacity of level_entries array
 * @param entry_count total number of entries added
 * @param node_count total number of nodes written
 * @param max_seq maximum sequence number seen
 * @param height levels the finished tree has, counted as the internal levels are built
 * @param min_key minimum key in tree
 * @param min_key_size size of minimum key
 * @param max_key maximum key in tree, the last key added, held in a buffer the next add reuses
 * @param max_key_size size of maximum key
 * @param max_key_cap allocated length of max_key, grown when a longer key arrives
 */
struct btree_builder_t
{
    block_manager_t *bm;
    block_manager_t *leaf_bm;
    btree_config_t config;

    btree_pending_leaf_t *current_leaf;
    int64_t first_leaf_offset;
    int64_t last_leaf_offset;
    int64_t prev_leaf_offset;

    int64_t *leaf_offsets;
    uint32_t num_leaf_offsets;
    uint32_t leaf_offsets_capacity;

    btree_level_entry_t *level_entries;
    uint32_t num_level_entries;
    uint32_t level_entries_capacity;

    uint64_t entry_count;
    uint64_t node_count;
    uint64_t max_seq;
    uint32_t height;

    uint8_t *min_key;
    size_t min_key_size;
    uint8_t *max_key;
    size_t max_key_size;
    size_t max_key_cap;
};

/**
 * btree_node_done
 * finish with a node from btree_node_read_cached; release the cache pin on a cache hit, or free the
 * node on a direct read
 * @param node the node, may be NULL
 * @param pin the cache pin, or NULL when the node came from a direct read
 */
static inline void btree_node_done(btree_node_t *node, cache_entry_t *pin)
{
    if (pin)
        cache_release(pin);
    else if (node)
        btree_node_free(node);
}

/**
 * btree_leaf_read_cached
 * btree_node_read_cached for a caller that walks the leaf chain. the first and last leaf offsets
 * come from the sstable's footer and each sibling link from the leaf before it, so a file can name
 * an internal node in any of them, and an internal node has none of the arrays a leaf is read
 * through
 * @param tree btree instance
 * @param offset leaf offset in the file
 * @param node out -- the leaf on success
 * @param pin out -- the cache pin on a cache hit, or NULL on a direct read
 * @return 0 on success, -1 when the node could not be read or is not a leaf
 */
int btree_leaf_read_cached(btree_t *tree, int64_t offset, btree_node_t **node, cache_entry_t **pin);

/* helpers shared across the btree translation units; not part of the public api */
int btree_leaf_serialize(const btree_pending_leaf_t *leaf, const int64_t prev_offset,
                         const int64_t next_offset, uint8_t **out, size_t *out_size);
int btree_internal_serialize(const btree_level_entry_t *entries, const uint32_t num_entries,
                             uint8_t **out, size_t *out_size);
int btree_descend_to_leaf(btree_t *tree, const uint8_t *key, const size_t key_size,
                          btree_node_t **out_node, cache_entry_t **out_pin);
int btree_node_read_cached(btree_t *tree, const int64_t offset, btree_node_t **node,
                           cache_entry_t **pin);

#ifdef TDB_TEST_INTERNALS
/**
 * btree_node_deserialize_direct
 * decode a node straight from a buffer, for the decoder fuzz target only
 * on the real read path these bytes arrive from the block manager, which verifies an xxHash32 over
 * them first, so a mutated file is rejected before the decoder ever sees it. a fuzzer working
 * through that path would only ever exercise the checksum, which is why this door exists
 * @param data the encoded node bytes, untrusted
 * @param data_size length of data
 * @param node out -- the decoded node on success, owning arena
 * @param arena the arena the node is decoded into, destroyed by the caller on failure
 * @return 0 on success, -1 when the bytes do not decode
 */
int btree_node_deserialize_direct(const uint8_t *data, size_t data_size, btree_node_t **node,
                                  arena_t *arena);
#endif

#endif /* __BTREE_INTERNAL_H__ */
